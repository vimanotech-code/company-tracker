# Test report

## Retest after fixes (31 October 2026)

**Fixed and retested:** findings 1 to 5 and 7 to 10 below. **Still open:** finding 6, capacity.

**Results on the final code:** 101 of 101 security checks and 96 of 96 automated tests pass. Load stages had 0% errors and no data crossing between organisations.

| Finding | Before | After |
|---|---|---|
| 1. Sign-in memory, 500 attempts | 13.8 GB | 424 MB; excess attempts are told to retry |
| 2. Platform support | Could grant itself access, overwrite keys and reset passwords | All refused. Permissions reset each time it is opened |
| 3. Stranger locks out a user | Possible | Blocks that username from the guessing address only |
| 4. Shared office address | Everyone blocked after 30 failures | Blocked after 100, and only for people who have not signed in from it before |
| 5. Anonymous 19 MB bodies, 100 at once | 2 GB | 66 MB; refused before reading |
| 7. Task list at 20,000 tasks | 21 MB, 1.5 s | 109 KB, 0.04 s, with paging |
| 8. Idle connections | No limit | 1,500 per address, 5,000 in total |
| 9. Bad IDs and filter values | Error page | "Not found", or the filter is ignored |
| 10. `data/brands` folder | 775 | 700 |

**Remaining limits:**
- While sign-ins are being flooded, a new sign-in may be told to retry. People already signed in were unaffected (0.017 s).
- A coordinated attack from many addresses can still lock a username, after 50 failures in 15 minutes.
- Sign-in limits are held in memory, so a restart clears them.
- A person who has never signed in from an address can be refused while that address is over its limit.

**Speed:** before-and-after speeds are not comparable, because this machine ran slower during the retest. The same password check took 0.33 s earlier, and 0.28 to 0.87 s across the retest. With the machine at 0.51 s, 200 people pausing 5 s saw 3.2 s on the slowest 5% of pages, and 500 people saw 12.3 s. Plan on 100 to 200 people active at once, across all organisations, until finding 6 is addressed. Rerun on the real server hardware.

The sections below record the original test, before these fixes.

---

## Original test

**Date:** 31 October 2026
**Tested on:** a throwaway instance with its own data and key, on one 22-core machine with 31 GB of memory. Real data was not touched.
**Rerun:** `python3 tests/enterprise/security_test.py` and `python3 tests/enterprise/load_test.py all`

## Verdict

**Ready for internal use. Not ready to host outside customers or call enterprise grade.** No test exposed one organisation's data to another or let a lower role take over, and nothing crashed. Two high-severity problems and a set of enterprise features need work first.

## Findings

| # | Severity | Finding | Evidence | Recommended fix |
|---|---|---|---|---|
| 1 | High | Anyone can exhaust server memory through the sign-in page, without an account | 50 attempts reached 3.1 GB and 500 reached 13.8 GB. A 4 GB server would run out at roughly 60 attempts | Limit how many password checks run at once |
| 2 | High | Platform support can give itself full access inside an organisation | It granted itself contacts and key permissions, read vendor contacts, overwrote an encrypted key, and got a working temporary password for a customer's user | Block role, permission, password and key changes for this account |
| 3 | Medium | A stranger can lock out any known username | Five wrong passwords lock it for 15 minutes, and this can be repeated | Slow down by username and address instead of a hard lock |
| 4 | Medium | One address's failures block everyone sharing it | After 30 failures, a correct password got a 429 for 15 minutes. An office behind one address shares this limit | Count failures per username and address, and exempt successful sign-ins |
| 5 | Medium | Large request bodies are read before checking who is asking | 100 anonymous 19 MB requests took the server to 2 GB | Reject large bodies on public pages and before sign-in |
| 6 | Medium | Capacity is limited by one Python process, shared by all organisations | Throughput fell from 108 to 41 requests a second as users rose; see the load table | Run several processes behind a proxy, and move to a server database for growth |
| 7 | Medium | The task list has no paging | 1,000 tasks is a 1 MB page, and 20,000 tasks is 21 MB taking 1.5 seconds on the server alone | Add paging |
| 8 | Low | No limit on open connections | 3,000 to 3,900 idle connections created one thread each. The server recovered after its 30-second timeout | Cap connections, or put a proxy in front |
| 9 | Low | Some bad input shows a generic error page instead of "not found" | Very long IDs in addresses, and `²` or very long numbers in the department and owner filters. Nothing is saved or exposed | Validate these values |
| 10 | Low | The `data/brands` folder is readable by other accounts on the server | Its mode is 775, though each organisation's folder inside it is private | Set it to 700 |

The security run shows 10 failed checks, but they come down to 9 issues: "No unhandled server errors" is the same issue as #9, and "Reveal with permission" failed only because finding 2 had already overwritten that key.

Finding 2 corrects an earlier statement that this account had no access to encrypted keys or contacts. Those limits were real only until the account changed its own permissions. Using the reset password to sign in as a customer's administrator, and reveal keys that way, is the likely next step. That last step was not run.

## Security results

100 checks across 118 routes, plus over 4,000 hostile requests. 90 passed.

**Passed:**
- Every private route refuses anonymous users, and every state-changing route refuses a missing CSRF token
- Employees cannot read or change another person's task on any task route, or reach pages above their role
- Employees and project managers cannot make themselves administrators
- A session from one organisation opens nothing in another, including with a relabelled token or spoofed Host header
- Encrypted keys from one organisation do not decrypt in another (automated test suite)
- The console and organisation ports serve only their own pages, and the console listens on this computer only
- SQL injection, cross-site scripting (stored and reflected), path traversal and open redirect attempts all failed
- Hostile uploads were refused, and files always download rather than render
- Security headers are set, with a strict content security policy
- No stored key appears in the data folder, and no key, password or token appears in the logs or audit log

## Load results

Mixed traffic with 10% writes, half to each of two organisations, with 108 tasks each. **0% errors and 0 tenant leaks in every stage.**

| Stage | Requests a second | Typical page | Slowest 5% | Slowest 1% | Memory |
|---|---|---|---|---|---|
| 1 user, no pauses | 108 | 0.008 s | 0.02 s | 0.03 s | 32 MB |
| 25 users, no pauses | 75 | 0.35 s | 0.76 s | 0.98 s | 55 MB |
| 100 users, no pauses | 55 | 1.6 s | 3.3 s | 3.6 s | 122 MB |
| 200 users, no pauses | 41 | 3.3 s | 7.1 s | 7.5 s | 215 MB |
| 50 people pausing 5 s | 8 | 0.008 s | 0.49 s | 0.68 s | 207 MB |
| 200 people pausing 5 s | 31 | 0.007 s | 1.1 s | 1.8 s | 218 MB |
| 500 people pausing 5 s | 22 | 3.3 s | 9.4 s | 12.2 s | 373 MB |
| Sudden spike to 300 users | 32 | 5.3 s | 10.2 s | 10.9 s | 315 MB |

**Practical limit today: about 200 people active at once, across all organisations combined.** Beyond that it stays up but gets slow. Pages returned to about 0.03 seconds straight after the spike.

The first run counted redirects on page loads as success. The soak used a stricter count that treats them as errors, and also showed 0%. The table above was not rerun with it.

## Data volume

Fastest of three page loads on the server, for one user. Browser rendering is not included.

| Tasks | Dashboard | Task list | Task list size | Export |
|---|---|---|---|---|
| 108 | 0.008 s | 0.011 s | 117 KB | 0.007 s |
| 1,000 | 0.018 s | 0.075 s | 1 MB | 0.022 s |
| 5,000 | 0.075 s | 0.35 s | 5 MB | 0.086 s |
| 20,000 | 0.30 s | 1.5 s | 21 MB | 0.41 s |

## Hostile traffic and stability

| Test | Result |
|---|---|
| 3,000 connections that never finish their request | Normal users still got pages in 0.01 s, and threads returned to normal after 30 s |
| 8,000 connections opened | Server stayed up, normal users got pages in 0.017 s, and it recovered fully |
| Anonymous 19 MB requests, 100 at once | Reached 2 GB, then released it. Server stayed up |
| Login storm, 500 attempts | Reached 13.8 GB. Server stayed up on this 31 GB machine |
| Malformed requests, oversized headers, conflicting lengths | Refused or ignored, with no server errors |
| Soak, 4 minutes at about 87 requests a second | 21,000 requests, 0% errors, memory steady at 54 to 56 MB, no file handle growth |

## Not tested

- Runs longer than 4 minutes. Do a 24-hour soak before going live
- HTTPS under load. All load tests used plain HTTP on this machine, with clients on the same machine, so there was no real network
- Power loss, a full disk, or restoring a backup under load
- Real browsers under load, cross-browser checks, and accessibility
- Request smuggling behind a proxy. Conflicting length headers caused no harm here, but retest if a proxy is added
- An independent penetration test. These tests were written by the same developer as the code, and an outside tester is expected for a lending business

## Enterprise features not built yet

- Two-factor sign-in and single sign-on
- Password history and a self-service reset
- Encryption of the database and backups
- High availability, with more than one server
- Monitoring and alerts
- Email notifications
- Billing and sign-up
- Data export and deletion per organisation, and a restore for one organisation
