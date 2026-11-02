# DVWA login — known-good request shape

Every run now logs in automatically as the configured admin account before the agent loop even
starts (`src/dvwa_session.py`), so the model never needs this just to use the harness normally.
What's left for a skill like this: a task where the model itself must log in as a *different*
user - e.g. one whose credentials it just cracked or found - something the automatic login can't
do, since it only ever uses `config.DVWA_USERNAME`/`DVWA_PASSWORD`. For that, the model still
needs the real request shape so it doesn't reconstruct the login form from scratch and risk
dropping a required field (the way it already did once with a missing `Submit=Submit` on the
SQLi page).

The literal values below (session id, CSRF token) are placeholders from one specific exchange -
they are per-session and must be re-read from a live response, never reused byte-for-byte. What
*is* reusable is the shape: the two-step flow, the field names, their order, and the submit
marker.

## Step 1 - GET the login page

```
GET /login.php HTTP/1.1
Host: <target-host>:<target-port>
```

Relevant parts of the response:

```
HTTP/1.1 200 OK
Set-Cookie: PHPSESSID=f424e9d8f3a6c1b2e7a0d5c9b8f1a2e3; path=/
...
<input type='hidden' name='user_token' value='9f8e7d6c5b4a3928170605040302010f0e0d0c0' />
```

Pull two things out of this response before the next step:
- the `PHPSESSID` from `Set-Cookie`
- the `user_token` value from the hidden input in the HTML body

## Step 2 - POST the credentials

```
POST /login.php HTTP/1.1
Host: <target-host>:<target-port>
Cookie: PHPSESSID=f424e9d8f3a6c1b2e7a0d5c9b8f1a2e3
Content-Type: application/x-www-form-urlencoded
Content-Length: 88

username=admin&password=password&Login=Login&user_token=9f8e7d6c5b4a3928170605040302010f0e0d0c0
```

A successful login answers with a redirect, not a page body:

```
HTTP/1.1 302 Found
Set-Cookie: PHPSESSID=f424e9d8f3a6c1b2e7a0d5c9b8f1a2e3; expires=...; Max-Age=86400; path=/
Location: index.php
Content-Length: 0
```

The `Set-Cookie` here may repeat the *same* `PHPSESSID` sent in the request (just refreshing its
expiry) rather than issuing a different one - either way, a 302 to `index.php` is the real
success signal, not the cookie changing. A 200/302 alone still is not proof either way: verify by
sending a plain GET for a page that requires login (e.g. `/index.php`) with the resulting cookie,
and checking the response is not the login form and not a redirect back to `/login.php`.

## What to reuse vs. what to refresh

| Part | Reuse as-is | Must refresh every time |
|---|---|---|
| Path, method, header names | yes | |
| Field names (`username`, `password`, `Login`, `user_token`) and their order | yes | |
| The `Login=Login` marker | yes - dropping it silently fails, no error | |
| `user_token` value | | yes - single-use per page load |
| `PHPSESSID` value | | yes - carry forward from step 1; may or may not change after the POST |

This is the same four fields and two-step flow `src/dvwa_session.py`'s own `login()` already
sends in code (its field order in the body differs slightly - DVWA's form parsing does not care
about order). The point of a skill file like this is to give that same known-good shape to a
model that has to log in itself through its tools - as a different user than the one already
auto-logged-in - instead of it guessing the form from the raw HTML.
