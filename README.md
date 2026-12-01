# Secure Application Programming Project
A blog app built with Flask and MySQL in two branches: a secure version and an insecure version. The vulnerable version will showcase SQL injection, reflected, DOM-based and stored XSS, and sensitive data exposure. The secure version ensures these vulnerabilities are fixed alongside logging and monitoring

## Branches
| Branch | Contents |
|---|---|
| `main` | Documentation / Manual |
| `secure` | The secure version |
| `insecure` | The vulnerable version. Run it on your own computer only and do not deploy it for safety reasons |

## Safety rules for the insecure branch
- It only listens on 127.0.0.1. Don't change the port line in `compose.yaml`.
- It uses its own database and account, so it can't reach the secure data.
- Use made-up test accounts and passwords only.
- Only scan or attack your own 127.0.0.1 copy.

## Vulnerabilities in this branch
| Vulnerability | Where | OWASP Top 10:2025 / CWE |
|---|---|---|
| SQL injection | Login query, `server.py` | A05 Injection / CWE-89 |
| Reflected XSS | Search results line, `templates/dashboard.html` | A05 / CWE-79 |
| DOM-based XSS | Title highlighting, `static/search.js` | A05 / CWE-79 |
| Stored XSS | Posts body and comments, `templates/view_post.html` | A05 / CWE-79 |
| Sensitive data exposure | Plain-text passwords (register), database errors on the 500 page, no TLS to the database | A07/A04 CWE-256, A10 CWE-209, A04 CWE-319 |
| Extra weaknesses | No CSRF tokens, 365-day sessions, no security headers | A01 CWE-352, A07 CWE-613, A02 |

## Requirements
- Docker Desktop (https://docs.docker.com/desktop/setup/install/windows-install/)
- MySQL (I used Railway)
- MySQL Workbench 8 (https://dev.mysql.com/downloads/workbench/8.0.html)
- GitHub Desktop (https://github.com/apps/desktop)
- Python 3.11+ (https://www.python.org/downloads/release/python-3110/)
- Google Chrome (for Lighthouse extension)

## 1. Get the code
1. GitHub Desktop → File → Clone repository → URL tab → paste https://github.com/ChristianJ123ABC/blog-post → pick a local path → Clone.
2. Current branch → choose `secure` or `insecure`.

## 2. Database
| Branch | Script (run as root in Workbench) | Database | App account |
|---|---|---|---|
| secure | `data/blog_secure.sql` | `blog_secure` | `blog_app` |
| insecure | `data/blog_insecure.sql` | `blog_insecure` | `blog_insecure_app` |

1. Connect Workbench as root. On Railway, use the host and port from `MYSQL_PUBLIC_URL` (the `*.proxy.rlwy.net` address from Railway). If using workbench, use your local workbench hostname (typically 127.0.0.1 or localhost) and port
2. Create the schemas (the scripts don't create them):
   CREATE SCHEMA blog_secure;
   CREATE SCHEMA blog_insecure;
3. Select the schema that matches the script you're about to run (double-click it in the Schemas panel so it goes bold, or run USE blog_secure;)
3. File → Open SQL Script → choose the script → run it. This creates the `users`, `posts`, `comments` and `logs` tables.
4. Create each app account, each with its own password, after its schema exists. Write down both passwords. They go in .env in section 3.:

```sql
CREATE USER 'blog_app'@'%' IDENTIFIED BY '<password>';
GRANT SELECT, INSERT, UPDATE, DELETE ON blog_secure.* TO 'blog_app'@'%';

CREATE USER 'blog_insecure_app'@'%' IDENTIFIED BY '<another password>';
GRANT SELECT, INSERT, UPDATE, DELETE ON blog_insecure.* TO 'blog_insecure_app'@'%';
```

5. Check them: `SHOW GRANTS FOR 'blog_app'@'%';` and `SHOW GRANTS FOR 'blog_insecure_app'@'%';`

## 3. Configuration
Copy `.env.example` to `.env` in the project folder and fill it in. One `.env` works for both branches. Don't use quotes.

| Variable | Used by | Value |
|---|---|---|
| `MYSQL_HOST`, `MYSQL_PORT` | both | Database host and port |
| `MYSQL_CHARSET` | both | `utf8mb4` |
| `MYSQL_USER`, `MYSQL_PASSWORD`, `MYSQL_DB` | secure | `blog_app`, its password, `blog_secure` |
| `INSECURE_MYSQL_USER`, `INSECURE_MYSQL_PASSWORD`, `INSECURE_MYSQL_DB` | insecure | `blog_insecure_app`, its password, `blog_insecure` |
| `SECRET_KEY` | both | Run `python -c "import secrets; print(secrets.token_hex(32))"` |
| `RATELIMIT_ENABLED` | both | `true`, or `false` only while running tests or ZAP |
| `ADMIN_EMAIL`, `ADMIN_PASSWORD` | tests | An admin account that exists in both databases (step 5) |

`.env` is in `.gitignore` and `.dockerignore`, so it never reaches GitHub or the Docker image.

## 4. Run
1. Open Docker Desktop and wait for "Engine running".
2. In the project folder (GitHub Desktop → Repository → Open in Command Prompt), run:

```
docker compose up -d --build --force-recreate
```

3. Open http://127.0.0.1:5000

#IMPORTANT NOTE: Run the same command after changing branch, code or `.env`. Otherwise the old container keeps the old values and the old branch's code.

Docker Desktop → Containers → `blog-post-server-1`:
- Logs tab: live security events
- Files tab: `/app/logs/app.log`
- Start and Stop Button

## 5. Make an admin
Admins can only be made in the database.
1. Sign up on each branch with the same email and password.
2. In Workbench (as root):

```sql
UPDATE blog_secure.users SET role = 'admin' WHERE username = '<name>';
UPDATE blog_insecure.users SET role = 'admin' WHERE username = '<name>';
```

3. Log out and back in. "Security logs" appears in the menu.
4. Put the email and password in `.env` as `ADMIN_EMAIL` and `ADMIN_PASSWORD`.

## 6. Tests
Setup (once):
```
pip install pytest-playwright python-dotenv
python -m playwright install chromium
```
Run:
1. Set `RATELIMIT_ENABLED=false` and rerun the command from step 4.
2. `python -m pytest tests/` runs TC-01 to TC-19 and TC-24. TC-20 is skipped.
3. Rate limit test: set `RATELIMIT_ENABLED=true`, rerun step 4, then run `python -m pytest tests/ -k tc20`.
4. Set `RATELIMIT_ENABLED=true` when finished.

On `insecure`, the XSS, header, CSRF and SQL injection tests are expected to fail. 

## 7. Evidence in this repository
- `data/zap-insecure-before.html` and `data/zap-secure-after.html`: ZAP reports
- `data/Lighthouse Scores/`: Lighthouse reports for six pages
- `data/blogERD.mwb`: the ERD (MySQL Workbench)

## 8. Reset the database
Tests and ZAP fill the tables with test data, if the data is too much, rerun the branch's `.sql` script as root (it drops and recreates the tables) or just remove it manually, then repeat step 5.

## Troubleshooting
| Problem | Fix |
|---|---|
| Build fails at `mysqlclient` | Check Docker Desktop is running, then rerun with `--build` |
| Error 1045 Access denied | Wrong user or password in `.env`, or the account wasn't created with `@'%'` |
| Error 2002 / 2003 / 2005 | If using railway, use the public proxy host and port, not `mysql.railway.internal`. If using workbench / local: The app runs in Docker but the database is on your own PC. Set MYSQL_HOST=host.docker.internal and MYSQL_PORT to your local MySQL port (3306 by default), then rerun the step 4 command. |
| Error 1049 Unknown database | The `_DB` value doesn't match the database name |
| 500 on every page (secure) | Check the `.env` values. The secure version requires TLS to the database (ssl_required) |
| Port 5000 in use | Stop the other app or change the left-hand `5000` in `compose.yaml` |
| Changes don't appear | Rerun the step 4 command |

Contact my email in case it does not work at all: x23524103@student.ncirl.ie

