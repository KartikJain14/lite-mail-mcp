# Mailcow Sent investigation

The checkout's `send_email` calls `sendOne`. The batch tool dispatches each item through the same function. Before this change, `sendOne` submitted MIME over SMTP and recorded the outcome locally. The available Git history contains no IMAP client or APPEND, and the request fields do not affect filing. The SMTP envelope sender and MIME From address are derived from the stored `from` setting. SMTP authentication separately uses the stored `username` setting. A Message-ID ending in `@mpstmeacm.com` is consistent with this version's From-domain logic and does not identify the mailbox local part or login.

The reported December 18 message at 16:33 IST (11:03 UTC) establishes that a copy existed in the SOGo Sent folder for `outreach@mpstmeacm.com`. Its submission client and filing path are unverified. The December 29 tool replies establish SMTP acceptance. Recipient-specific delivery and any separate filing path remain unverified. This checkout has no live configuration or local Mailcow logs, and DNS resolution blocked SSH to the ACM VPS during this investigation.

## Mailcow settings

The bridge's default IMAP target matches Mailcow's standard configuration, which serves implicit TLS on port 993 on the Mailcow hostname. Verify the actual bound port if the deployment customizes its service bindings. The configured identity and credential must have IMAP access as well as SMTP access. If Mailcow requires an app password for this mailbox, use one authorized for both protocols. [Mailcow client settings](https://docs.mailcow.email/client/client-manual/) · [Mailcow app passwords](https://docs.mailcow.email/client/client-apple/)

Mailcow's stock Dovecot configuration auto-subscribes `Sent` and also marks names such as `Sent Items` and `Sent Messages` with the Sent special-use attribute when those folders exist. If discovery encounters more than one selectable folder, verify SOGo's actual folder for the authenticated account and enter that exact name in `IMAP_SENT_FOLDER`. [Mailcow Dovecot folder configuration](https://github.com/mailcow/mailcow-dockerized/blob/master/data/conf/dovecot/dovecot.folders.conf)

## Read-only production verification

1. Inspect the running bridge's admin console for its configured From address and SMTP username. After the revised bridge is deployed, call `get_status` or authenticated `GET /api/status` to verify the stored identities, SMTP and IMAP authentication, and the actual Sent mailbox path. Confirm the returned folder matches the Sent folder selected in SOGo for that same authenticated account. If the From is an alias, check the login account's folder.
2. From the Mailcow Compose directory, search retained Postfix logs for the three exact Message-IDs. The command below assumes the standard `postfix-mailcow` service name and includes Dec 29 IST plus a small time margin. Search rotated or centralized logs if the running container lacks the relevant history.

   ```sh
   docker compose logs --no-color --since '2026-12-28T18:00:00Z' --until '2026-12-30T00:00:00Z' postfix-mailcow |
     rg -F -e '<yUIh3ccaIgCdFNeEHB8RILOgVDiXBnMyp1FuwOHMpMg@mpstmeacm.com>' \
       -e '<TbrCoMWvJUMRB2P6YUBiIEL_CghSRvpFPDHh88y5V3E@mpstmeacm.com>' \
       -e '<Pwiww9XBlU7S7-AwcBoFbAfffkUh8Afdmkf_G4giZSk@mpstmeacm.com>'
   ```

3. Search the same logs for each queue ID and follow any `queued as` ID across filtering or reinjection. Match the initial submission's `sasl_username`, the queue manager's `from=<…>`, and each recipient's transport result. An outbound `status=sent` records acceptance by the next hop. Deferred and bounced statuses describe different outcomes. To verify the exact historical MIME From, inspect the original headers in a known copy if one is accessible.
4. If retained, correlate the December 18 message's Message-ID with Postfix, Dovecot and SOGo logs around 11:03 UTC. Look for the submission login and a Sent save or APPEND under the same account. For the three December 29 IDs, use an authenticated read-only Message-ID lookup restricted to the relevant Sent folders. A log without per-command IMAP auditing cannot determine whether an APPEND occurred.

   From the Mailcow Compose directory, Dovecot can list the mailbox names and search the verified Sent folder without returning message contents. Set `sent_folder` to the folder selected by SOGo for this account. The search output contains only the mailbox GUID and message UID for each match. [Dovecot mailbox listing](https://doc.dovecot.org/main/core/man/doveadm-mailbox.1.html) · [Dovecot search](https://doc.dovecot.org/2.4.3/core/man/doveadm-search.1.html)

   ```sh
   login='outreach@mpstmeacm.com'
   docker compose exec -T dovecot-mailcow doveadm mailbox list -u "$login"
   sent_folder='Sent'
   for id in \
     '<yUIh3ccaIgCdFNeEHB8RILOgVDiXBnMyp1FuwOHMpMg@mpstmeacm.com>' \
     '<TbrCoMWvJUMRB2P6YUBiIEL_CghSRvpFPDHh88y5V3E@mpstmeacm.com>' \
     '<Pwiww9XBlU7S7-AwcBoFbAfffkUh8Afdmkf_G4giZSk@mpstmeacm.com>'
   do
     printf '%s\n' "$id"
     docker compose exec -T dovecot-mailcow doveadm search -u "$login" \
       mailbox "$sent_folder" HEADER Message-ID "$id"
   done
   ```

   If the configured SMTP login differs from `outreach@mpstmeacm.com`, repeat the lookup in the confirmed Sent folder of the SMTP login account.

## Safe verification plan

Run `go test -race ./internal/bridge -run '^TestSentArchive$'`. This uses in-memory SMTP and IMAP connections with TLS and synthetic credentials. It exercises single and batch sends, exact MIME parity, folder discovery, APPEND rejection, restart recovery, and a lost APPEND response. It also verifies status checks perform no SMTP transaction or message search and return no secrets. On Mailcow, stop after the read-only checks above. Any future end-to-end delivery test should use an authorized staging account and sink recipient.
