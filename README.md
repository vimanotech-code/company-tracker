# Project Tracker

A self-hosted, white-label project tracker for running many brands from one installation. It needs only Python 3.10 or newer, plus `python3-cryptography` for encrypted keys. There is no database server to install.

## Start

```bash
./start.sh
```

| Who | Address | Sign in as |
|---|---|---|
| Product owner | http://localhost:9000/platform/ | `owner` |
| An organisation's team | http://creditmantra.localhost:8080 | their own accounts |

The owner console has its own port and only answers on the server itself. Organisation addresses cannot reach it, and the console port serves nothing else. Chrome, Edge and Firefox open `*.localhost` without setup; Safari may not.

For the office network over HTTPS, point wildcard DNS (`*.tracker.company.com`) at the server, then:

```bash
TRACKER_DOMAIN=tracker.company.com ./start.sh --lan
```

Organisations then open at `https://creditmantra.tracker.company.com:8443`. Without a domain they open at `/b/<name>/login`. To reach the console from another computer, use an SSH tunnel to port 9000 rather than exposing it. The first run creates a self-signed certificate covering the domain and its subdomains; browsers warn until it is trusted or replaced. To keep it running after reboots, see `deploy/creditmantra-tracker.service`.

## Brands

The **owner console** creates, suspends and opens organisations (brands), and shows each one's projects, team size and progress without task content.

- **Separation:** each brand has its own database, files and derived encryption key. A session from one brand does not work in another.
- **White label:** under **Brand**, each brand's administrator sets its name, logo, colour, tagline, description, legal name, support details, footer and task ID prefix. Brand pages do not show your platform's name.
- **Opening an organisation:** a one-time link valid for 60 seconds signs you in as a visible **Platform support** account. A banner shows while you are in, every action is in the brand's audit log, and it has no access to encrypted keys or vendor contacts. The brand's administrator can deactivate it to refuse support access.
- **Limits:** each brand can have a plan label, a user limit and a custom domain. A custom domain needs DNS and an HTTPS certificate for that name on the server.

**Not included yet:** online sign-up, subscription billing, deleting a brand, and restoring one brand alone (a restore replaces all brands). Suspend a brand to stop access.

## Projects and team

An organisation can run many projects. The **Project** selector in the sidebar scopes the dashboard, tasks, departments, pendency and timeline to one project, or to all. My work and Approvals always cover every project. Departments, team, vendors, time standards, risks and changes are shared across an organisation's projects. Projects never cross organisations, and each person belongs to one organisation.

Project managers and administrators create projects. **Team** lists everyone for managers, and the person's own department for others.

## Vendors

**Vendors & APIs** holds one record per vendor, with many agreements under it.

- **Agreements:** type, status from draft to countersigned, dates, notice period, renewal, value, billing, SLA and signatory.
- **Contacts:** kept under the vendor, optionally tied to one agreement, with roles including escalation levels. They need the contacts permission, and each view is logged.
- **Multi-vendor coverage:** shows which functions rely on one vendor and which have a live backup. Each API is marked Primary, Backup, Available, Evaluating or Retired.
- **Also on each vendor:** payments, documents, an activity and escalation log with follow-ups, a quarterly scorecard, security review, data access and exit plan.
- **Across all vendors:** Needs attention lists renewals, overdue payments, due follow-ups and vendors with no contact.
- **On tasks:** link vendors to a task, or mark a pendency as waiting on a vendor. It then shows on that vendor's page.

## Time to complete

Each task shows a suggested effort and duration, from these levels:

1. **Built-in suggestion** per task type, in `tracker/kinds.py`. These are starting figures, not measurements.
2. **Department standard:** set under **Time standards** by the department head for their department, or by a project manager for any department. It replaces the suggestion.
3. **Agreed time on the task:** only the department head or a project manager can set it, by accepting the suggestion or entering their own with a reason. Who set it and when is shown and logged.

The task then shows actual hours against agreed time and flags any overrun. Setting a time shares it across steps with no estimate, and fills in the deadline if the task has a start date but no deadline (counting Monday to Friday). **Apply to open tasks** on Time standards does this for a whole department without touching tasks that already have a time.

## How a task moves

| Status | Colour | Meaning |
|---|---|---|
| Not Started | Grey | No step done and no time logged |
| In Progress | Blue | Work has begun. Percentage = steps done / total steps |
| Awaiting Approval | Amber | All steps done and submitted, possibly at 100%, but not yet official |
| Blocked | Red | At least one blocking pendency is open |
| Completed | Green | Approved by the department head or a project manager |

Nobody types a percentage: it is calculated from the steps. Submitting requires all steps done, no blocking pendency, finished dependencies, and evidence where required. Nobody can approve their own work.

**Time taken:** enter hours when marking a step done, or use Log time on the task. Each task shows estimated hours, actual hours and elapsed days.
**Resource allocation:** the Resources page shows each person's open tasks and steps, remaining estimated hours, logged hours and load against weekly capacity, plus the hiring plan.
**Pendency:** a pendency names the department and optionally the person holding things up. It shows on their My work page and on the Pendency board with its age, and that person gets access to the task until it is resolved.

## Task details

Each task has a type, and the type decides which details it asks for. An API task asks for UAT and production endpoints, domain, authentication, key name and key location; a domain task asks for registrar and expiry; a bank task asks for the bank and the last 4 account digits. Fields marked required must be filled before the task can be submitted for approval. Field lists are in `tracker/kinds.py`.

Each API under Vendors & APIs has the same form, and an API cannot be marked Live until its required details and production endpoint are added.

## Encrypted keys

API, infrastructure, app store, account and system pages have an **Encrypted keys** section for actual key values.

1. Create the master key once, on the server. It needs the `python3-cryptography` package, which is already on this machine:

   ```bash
   python3 manage.py vault-init
   ```

2. Copy `~/.config/creditmantra-tracker/vault.key` somewhere safe and separate from your backups. **If it is lost, stored keys cannot be recovered.**
3. Grant **Encrypted API keys** to the few people who need it (Users → person). Nobody has it by default, not even the admin; grants are recorded in the audit log.

Values are encrypted with AES-256-GCM. Revealing one needs the user's password each time and is logged; values never appear in logs, exports or the audit log. Key pages refuse to work without HTTPS, except on the server itself. Keys typed into any other field are refused.

**What this protects against:** a stolen database or backup file, and colleagues without the permission. **What it does not:** anyone with control of the server account can read both the database and the master key, and a Super Administrator can grant themselves access (though that is logged). For production keys, a dedicated secrets manager with its own access control is still stronger.

To replace the master key, stop the server and run `python3 manage.py vault-rotate`. Keep the old key file while older backups exist, because they still need it.

## Roles

| Role | Sees | Can do |
|---|---|---|
| Super Administrator | Everything | Manage users and departments, plus everything a Project Manager can do |
| Project Manager | All tasks | Manage and approve any task, decide change requests |
| Department Head | Own department, plus work routed to them or their department | Manage and approve tasks in their department |
| Team Leader | Same as Department Head | Manage tasks in their department; cannot approve |
| Employee | Tasks assigned or pending with them (an admin can widen this to their department) | Update assigned work, log time, raise pendencies |

Vendor agreements, vendor contact details and the audit log are separate permissions, off by default and set per user. Only a person with the contacts permission sees vendor phones and emails, and each view is logged.

## Privacy and security

- Passwords are hashed with scrypt. Five wrong passwords block that username from that address for 15 minutes, so a stranger elsewhere cannot lock anyone out. Password checks run a few at a time, to protect server memory. Sessions end after 30 idle minutes or 12 hours.
- Every action is checked on the server per user. Tasks a user may not see return "not found".
- Forms are protected against cross-site requests, and output is escaped with a strict content security policy.
- The audit log is append-only at database level.
- Free text that looks like a password, API key, PAN or Aadhaar number is refused, except in Encrypted keys.
- Attachments are limited by type and size, stored outside the web root and only ever downloaded. Attachments on confidential tasks are limited to the owner, department head and managers.
- The server refuses to serve the network without HTTPS.

**Known limits.** The database and backups are protected by file permissions, not encrypted, so keep them on an encrypted disk. Self-service password reset and email notifications are not included. SQLite with this server suits an office of up to about 100 users; beyond that, move to a dedicated database.

## What was imported

| Sheet | Used as |
|---|---|
| Project Check List, Milestones Phase 1, Marketing Checklist | Tasks, merged and de-duplicated |
| Vendor agreements, API Dependency, All Journey API Check list | Vendors, agreements, contacts and API trackers; contacts restricted |
| Employee Tracker | Hiring plan |
| Master Dashboard | PMO Head's name only |

Never read: **Credentials**, **Employee Details**, **Contacts**. Not imported because they hold template sample content: **Dependencies, Risk, Issues**, **Change Log**, **Call Notes and actions**, **Project Timelines**, **Task Status for Projects**.

The implementation steps on imported tasks are a proposed starting point from `tracker/importer.py`. Hours and dates start empty for owners to fill in.

## Administration

```bash
python3 manage.py backup
```

This writes to `backups/`, keeps the latest 30, and test-restores each one. Schedule it daily with cron and copy the files off the server.

```bash
python3 manage.py verify-backup backups/<file>.tar.gz
```

```bash
python3 manage.py restore backups/<file>.tar.gz
```

Stop the server before restoring. A restore replaces every brand; the previous data is kept alongside.

To recover the platform owner, or a brand's administrator:

```bash
python3 manage.py reset-admin
```

```bash
python3 manage.py reset-admin --brand creditmantra
```

```bash
python3 -m unittest discover -s tests
```

## Rollout

1. Sign in as admin and change the password.
2. Create department heads and team leaders, then activate the imported people (Users → person → Activate).
3. Ask each department head to assign owners, correct steps, and enter hours and deadlines. The dashboard's Planning gaps line tracks what is left.
4. Update tasks the workbook notes as already underway; they carry a note saying so.
5. Start `--lan` on the office server, schedule backups, and test one restore.
6. Decide where API credentials live (task CM-108): Encrypted keys here, or a dedicated secrets manager. The workbook's Credentials sheet is currently blank apart from API names; keep it that way, and restrict the old workbook, which holds vendor phone numbers and emails.
# company-tracker
# company-tracker
