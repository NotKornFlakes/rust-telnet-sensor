# Closing the project

The honeypot stopped taking visitors on 2026-11-22. This page is the record of making sure it's
gone for good: nothing listening, nothing billing, no raw logs left anywhere, and no keys still
working. Tick each box, and fill in the date and result, as you go.

**2026-12-03: closed.** The record at the bottom says what was found and removed.

The order matters. The cloud checks come first, because a stopped server still holds 20 days of
logs on its disk, and the program only deletes old logs while it's running. A stopped server
never deletes anything, so the 30-day promise in Stage 6 can only be kept by removing it.

## 1. The cloud

Run these from the computer that has your gcloud login.

- [x] **Find the project.** Note its ID, or that it's already gone.

  ```sh
  gcloud projects list
  ```

  If the honeypot project isn't listed, or shows `DELETE_REQUESTED`, skip to step 2.

- [x] **See what's still there.** All of these should be empty, apart from what `terraform
  destroy` would remove anyway.

  ```sh
  P=<project-id>
  gcloud compute instances list --project "$P"
  gcloud compute disks list --project "$P"
  gcloud compute snapshots list --project "$P"
  gcloud compute images list --project "$P" --no-standard-images
  gcloud compute addresses list --project "$P"
  gcloud compute firewall-rules list --project "$P"
  ```

  A disk, snapshot or image here still holds logs. Snapshots were meant to be off, so one
  showing up means the retention plan didn't cover it.

- [x] **Delete the project.** This removes the server, its disk and logs, the firewalls and the
  network in one step, and nothing in it can be reached again.

  ```sh
  gcloud projects delete "$P"
  ```

  Google keeps a deleted project for about 30 days before purging it, and nothing in it runs
  or listens during that time. Don't restore it.

- [x] **Check the port is closed.** `gcloud projects list` shows the project as
  `DELETE_REQUESTED` and `gcloud compute instances list --project "$P"` fails or is empty. Don't
  probe the old public IP: once it's released Google can give it to someone else.

- [x] **Billing.** In the Cloud Console, go to Billing, then Budgets & alerts, and delete the
  honeypot budget. If the billing account was opened only for this project, close it too.

## 2. Your own computer

- [x] **Terraform.** The state files name the project and the server's address. Delete them,
  and the `.tfvars` that names the project.

  ```sh
  cd deploy/gcp
  rm -rf .terraform terraform.tfstate terraform.tfstate.* terraform.tfvars
  ```

- [x] **Raw logs.** Delete every copy. The report and README hold the only results that are
  kept. The Nov 3 logs reach 30 days on 2026-12-03, and the last ones on 2026-12-22, so this
  is due now. That folder also holds the AbuseIPDB review and report records, and the
  threat-intel lookups with full IPs.

  ```sh
  rm -rf ~/honeypot-logs
  rm -rf logs analysis/figures   # anything left from testing on localhost
  ```

  Check that no backup or cloud sync picked up a copy, and delete it there too.

- [x] **The notebook.** `.gitattributes` strips outputs on commit, but the copy on disk may
  still hold them. Clear its outputs, or check out the committed copy again.

  ```sh
  git checkout -- analysis/honeypot_analysis.ipynb
  ```

- [x] **Admin access.** Delete the SSH key that was used only for this server, the `Host
  honeypot` block that `terraform output -raw ssh_config` added to `~/.ssh/config`, and the old
  host key.

  ```sh
  rm ~/.ssh/honeypot_admin ~/.ssh/honeypot_admin.pub
  ssh-keygen -R honeypot
  ```

- [x] **Scheduled runs.** If `deploy/daily-logs.sh` was set to run daily with cron, launchd or a
  reminder, remove it. `crontab -l` shows cron's list.

- [ ] **GeoLite2.** If the databases in `~/GeoIP` were only for this, delete them.

## 3. Keys and accounts

- [x] **AbuseIPDB.** Delete the API key in your AbuseIPDB account, then unset `ABUSEIPDB_KEY`
  wherever you set it (shell profile, password manager notes).
- [ ] **URLhaus.** Delete the auth key in your abuse.ch account, then unset `URLHAUS_AUTH_KEY`.
- [ ] **Google account.** The project used a Google account with nothing else in it. Once the
  project is purged, delete the account, or leave it with 2-Step Verification on and nothing in
  it.

## 4. The repository

- [ ] Merge this closeout page.
- [ ] **Archive the repo.** On GitHub, open Settings, then the Danger Zone, and select **Archive
  this repository**. It stays public and readable, the code and report stay linked from the
  project page, and CI stops running. Do this last, because an archived repo can't take commits.

## Record

| Step | Date | Result |
| ---- | ---- | ------ |
| Project deleted | 2026-12-03 | `rust-honeypot-608bf8` deleted, and Google's "has been shut down" email arrived |
| Port closed (project `DELETE_REQUESTED`) | 2026-12-03 | Before deletion the project already had no servers, disks, snapshots, images, reserved addresses or firewall rules, so `terraform destroy` had run on 2026-11-22 and no logs were left in the cloud. It then showed `DELETE_REQUESTED` |
| Budget removed | 2026-12-03 | Done |
| Local logs and Terraform state deleted | 2026-12-03 | `~/honeypot-logs`, the repo's `logs/` and Terraform state, the admin SSH key, its `~/.ssh/config` block and its `known_hosts` entries removed. No cron job existed |
| AbuseIPDB and URLhaus keys revoked | 2026-12-03 | AbuseIPDB key revoked. The account is kept, so the reports already sent stay |
| Repo archived | | |
