package bridge

import (
	"context"
	"log"
	"time"
)

type archiveResult struct {
	Status string `json:"status"`
	Folder string `json:"folder,omitempty"`
	UID    uint32 `json:"uid,omitempty"`
	Stage  string `json:"stage,omitempty"`
}

type archiveJob struct {
	Target      imapTarget
	MIME        string // encrypted with the instance key
	Date        time.Time
	Folder      string // resolved and persisted before the first APPEND
	Ready       bool
	Attempts    int
	Next        time.Time
	Fingerprint string
}

const archiveQueueLimit = 128 << 20 // encrypted payload bytes

func (a *app) archive(ctx context.Context, id string, prior archiveResult) archiveResult {
	a.archiveMu.Lock()
	if a.archiving == nil {
		a.archiving = make(map[string]bool)
	}
	if a.archiving[id] {
		a.archiveMu.Unlock()
		return prior
	}
	a.archiving[id] = true
	a.archiveMu.Unlock()
	defer func() {
		a.archiveMu.Lock()
		delete(a.archiving, id)
		a.archiveMu.Unlock()
	}()

	var job archiveJob
	var cfg smtpConfig
	a.store.view(func(d database) {
		job = d.Archives[id]
		_ = a.store.decrypt(d.SMTP, &cfg)
	})
	if !job.Ready {
		return prior
	}
	result := a.appendArchive(ctx, id, job, cfg)
	err := a.store.update(func(d *database) error {
		job = d.Archives[id]
		if result.Status == "archived" {
			delete(d.Archives, id)
		} else {
			job.Attempts++
			job.Next = time.Now().Add(time.Minute << min(job.Attempts-1, 5))
			d.Archives[id] = job
		}
		now := time.Now()
		if record, ok := d.Sends[job.Fingerprint]; ok && record.Result.MessageID == id {
			record.Result.Archive = &result
			record.Expires = max(record.Expires, now.Add(2*time.Minute).Unix())
			d.Sends[job.Fingerprint] = record
		}
		for name, key := range d.Keys {
			if key.Result.MessageID == id {
				key.Result.Archive = &result
				key.Expires = max(key.Expires, now.Add(7*24*time.Hour).Unix())
				d.Keys[name] = key
			}
		}
		for i := range d.History {
			if d.History[i].Result.MessageID == id {
				d.History[i].Result.Archive = &result
			}
		}
		return nil
	})
	if err != nil {
		log.Print("could not persist Sent archive result")
		if result.Status != "archived" {
			result.Stage = "storage"
		}
	}
	return result
}

func (a *app) appendArchive(ctx context.Context, id string, job archiveJob, cfg smtpConfig) archiveResult {
	result := archiveResult{Status: "pending", Folder: job.Folder}
	target := a.imapTarget(cfg)
	if target.Host != job.Target.Host || target.Port != job.Target.Port || target.User != job.Target.User || cfg.Password == "" {
		result.Stage = "configuration"
		return result
	}
	var mime []byte
	if err := a.store.decrypt(job.MIME, &mime); err != nil {
		result.Stage = "storage"
		return result
	}
	c, stage := a.openIMAP(ctx, target, cfg.Password)
	if stage != "" {
		result.Stage = stage
		return result
	}
	defer c.close()
	folder := job.Folder
	if folder == "" {
		var err error
		folder, err = c.sentFolder(target.Folder)
		if err != nil {
			result.Stage = "sent_folder"
			return result
		}
	}
	result.Folder = folder
	if _, err := c.run("EXAMINE "+imapQuote(folder), nil, nil); err != nil {
		result.Stage = "sent_folder"
		return result
	}
	uid, err := c.findMessage(id)
	if err != nil {
		result.Stage = "search"
		return result
	}
	if uid == 0 {
		if job.Folder == "" {
			if err := a.store.update(func(d *database) error {
				current := d.Archives[id]
				current.Folder = folder
				d.Archives[id] = current
				return nil
			}); err != nil {
				result.Stage = "storage"
				return result
			}
		}
		uid, err = c.append(folder, job.Date, mime)
		if err != nil {
			result.Stage = "append"
			return result
		}
		if uid == 0 {
			uid, _ = c.findMessage(id)
		}
	}
	return archiveResult{Status: "archived", Folder: folder, UID: uid}
}

func (a *app) retryArchives(ctx context.Context) {
	now := time.Now()
	var ids []string
	a.store.view(func(d database) {
		for id, job := range d.Archives {
			if job.Ready && !now.Before(job.Next) {
				ids = append(ids, id)
			}
		}
	})
	for _, id := range ids {
		if ctx.Err() != nil {
			return
		}
		a.archive(ctx, id, archiveResult{Status: "pending"})
	}
}

func (a *app) archiveWorker(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		a.retryArchives(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
