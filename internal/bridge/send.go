package bridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"sync"
	"time"
)

type rejectedRecipient struct {
	Field string `json:"field"`
	Index int    `json:"index"`
	Code  int    `json:"smtp_code"`
}

type sendResult struct {
	smtpFailure
	MessageID  string              `json:"message_id,omitempty"`
	Accepted   int                 `json:"accepted_recipients"`
	Rejected   []rejectedRecipient `json:"rejected_recipients,omitempty"`
	Duplicate  bool                `json:"duplicate,omitempty"`
	RetryAfter int                 `json:"retry_after_seconds,omitempty"`
}

type sendRecord struct {
	Result  sendResult
	Expires int64
}

type sendKey struct {
	Fingerprint string
	sendRecord
}

type historyEntry struct {
	At     int64      `json:"at"`
	Client string     `json:"client"`
	Result sendResult `json:"result"`
}

var errSkipSend = errors.New("skip SMTP transaction")

func sendError(stage, msg string) sendResult {
	return sendResult{smtpFailure: failure(stage, msg, nil)}
}

func (a *app) takeSMTP(ctx context.Context, max int) bool {
	for ctx.Err() == nil {
		a.controlsMu.Lock()
		if a.running < max {
			a.running++
			a.controlsMu.Unlock()
			return true
		}
		if a.smtpWait == nil {
			a.smtpWait = make(chan struct{})
		}
		wait := a.smtpWait
		a.controlsMu.Unlock()
		select {
		case <-ctx.Done():
			return false
		case <-wait:
		}
	}
	return false
}

func (a *app) releaseSMTP() {
	a.controlsMu.Lock()
	defer a.controlsMu.Unlock()
	a.running--
	if a.smtpWait != nil {
		close(a.smtpWait)
		a.smtpWait = nil
	}
}

func (a *app) sendBatch(ctx context.Context, grantID string, raw []json.RawMessage, l limits) []sendResult {
	results := make([]sendResult, len(raw))
	work := make(chan int, len(raw))
	for i := range raw {
		work <- i
	}
	close(work)
	var wg sync.WaitGroup
	for range min(l.Concurrency, len(raw)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range work {
				results[i] = a.sendOne(ctx, grantID, raw[i], l)
			}
		}()
	}
	wg.Wait()
	return results
}

func (a *app) sendOne(ctx context.Context, grantID string, raw json.RawMessage, l limits) sendResult {
	var input email
	if err := strictJSON(bytes.NewReader(raw), &input); err != nil {
		return sendError("validation", "Use the documented email fields and field types.")
	}
	msg, err := prepareEmail(input, int64(l.AttachmentMiB)<<20)
	if err != nil {
		return sendError("validation", err.Error())
	}
	input.Key = ""
	payload, err := json.Marshal(input)
	if err != nil {
		return sendError("validation", "Invalid message content.")
	}
	messageHash := digest(string(payload))
	if !a.takeSMTP(ctx, l.Concurrency) {
		return sendError("timeout", "The call ended before this message could be sent. Retry with the same idempotency key.")
	}
	defer a.releaseSMTP()
	var cfg smtpConfig
	var result sendResult
	var fingerprint, explicit, clientName string
	err = a.store.update(func(d *database) error {
		now := time.Now()
		d.prune(now)
		g := d.Grants[grantID]
		if g.Expires <= now.Unix() || g.Resource != a.resourceURL() || g.Scope != scope {
			result = sendError("authorization", "This connection has expired or was revoked. Reconnect before sending.")
			return errSkipSend
		}
		clientName = g.Name
		if d.SMTP == "" || a.store.decrypt(d.SMTP, &cfg) != nil {
			result = sendError("configuration", "SMTP is unavailable. Check the connection in the admin console.")
			return errSkipSend
		}
		fingerprint = a.store.sign("message", cfg.From+"\x00"+cfg.Name+"\x00"+messageHash)
		if msg.Key != "" {
			explicit = a.store.sign("idempotency", g.Client+"\x00"+msg.Key)
			if prior, ok := d.Keys[explicit]; ok {
				if prior.Fingerprint != messageHash {
					result = sendError("idempotency", "This idempotency key was already used with different message content.")
				} else {
					result = prior.Result
					result.Duplicate = true
				}
				return errSkipSend
			}
		}
		if prior, ok := d.Sends[fingerprint]; ok {
			result = prior.Result
			result.Duplicate = true
			if explicit != "" && prior.Result.Status != "unknown" && len(d.Keys) < 10000 {
				prior.Expires = now.Add(7 * 24 * time.Hour).Unix()
				d.Keys[explicit] = sendKey{messageHash, prior}
				return nil
			}
			return errSkipSend
		}
		if ctx.Err() != nil {
			result = sendError("timeout", "The call ended before this message could be sent. Retry with the same idempotency key.")
			return errSkipSend
		}
		if len(d.Rate) >= d.Limits.Rate {
			result = sendError("rate_limit", "The instance sending limit was reached. Retry after the indicated delay.")
			result.RetryAfter = max(1, int(time.Until(time.Unix(0, d.Rate[len(d.Rate)-d.Limits.Rate]).Add(time.Minute)).Seconds())+1)
			return errSkipSend
		}
		if len(d.Sends) >= 10000 || explicit != "" && len(d.Keys) >= 10000 {
			result = sendError("storage", "The deduplication ledger is full. Retry after earlier records expire.")
			return errSkipSend
		}
		at := strings.LastIndexByte(cfg.From, '@')
		result = sendError("delivery", "This message is in progress or was interrupted. Check the provider using the message ID before another attempt.")
		result.Status = "unknown"
		result.MessageID = fmt.Sprintf("<%s@%s>", randomToken(), cfg.From[at+1:])
		record := sendRecord{Result: result, Expires: now.Add(7 * 24 * time.Hour).Unix()}
		d.Sends[fingerprint] = record
		if explicit != "" {
			d.Keys[explicit] = sendKey{messageHash, record}
		}
		d.Rate = append(d.Rate, now.UnixNano())
		return nil
	})
	if errors.Is(err, errSkipSend) || err == nil && result.Duplicate {
		return result
	}
	if err != nil {
		return sendError("storage", "The server could not reserve the message. No SMTP transaction started.")
	}
	result = transmit(ctx, cfg, msg, result)
	err = a.store.update(func(d *database) error {
		now := time.Now()
		switch result.Status {
		case "failed":
			delete(d.Sends, fingerprint)
			delete(d.Keys, explicit)
		case "accepted", "partial", "unknown":
			record := sendRecord{Result: result, Expires: now.Add(2 * time.Minute).Unix()}
			if result.Status == "unknown" {
				record.Expires = now.Add(7 * 24 * time.Hour).Unix()
			}
			d.Sends[fingerprint] = record
			if explicit != "" {
				record.Expires = now.Add(7 * 24 * time.Hour).Unix()
				d.Keys[explicit] = sendKey{messageHash, record}
			}
		}
		d.History = append(d.History, historyEntry{now.Unix(), clientName, result})
		if len(d.History) > 500 {
			d.History = slices.Clone(d.History[len(d.History)-500:])
		}
		return nil
	})
	if err != nil {
		log.Print("could not persist an SMTP result")
		result.Message = strings.TrimSpace(result.Message + " The send record could not be updated. Keep the message ID when checking with the provider.")
	}
	return result
}
