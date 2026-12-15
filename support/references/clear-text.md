# Clear-text credentials, found while hunting (`cleartext.py`)

The owner's rule (2026-12-11), in the owner's words:

> A credential readable in clear text is a CRITICAL finding whether or not the threat being hunted calls it out. It
> is reported as its own finding, never folded into the threat's exposure counts, and never called critical without
> proof.

It is part of every run that reads configuration or logs: a feed run, a `model` run, a `refresh` and an `--ir` run.
No flag turns it on or off.

## In memory only

Wherever a run already reads configuration or logs (named values, app settings, policies, backend and logger
credentials, pipeline variables, diagnostics settings, connection objects, the log tables it queries), it classifies
the values **in memory**, as the read is saved. `_common.save()` runs every read through `cleartext.Scan` before it
reaches the disk: a credential is replaced by a marker, `[clear-text: <rule>, <n> chars, <band> entropy; not saved]`,
and what was found is written beside the read, in `clear-text/<name>.clear-text.json`:

| Kept, per item | Never kept |
|---|---|
| object id, element path, rule matched, value length, entropy band (low, medium, high: under 3, 3 to 4, 4 and more bits a character) | the value, a prefix or a suffix of it, a hash of it (SHA-256, SHA-1, MD5 or any other), a sample, a snippet |

Nothing of a value is printed: a save line says how many it found (`clear-text=3`), never what. Microsoft Graph's
`hint` on a password credential (its first characters) is replaced too: a prefix is never kept. A project collector
that saves reads its own way calls `cleartext.Scan` first, or saves through `_common.save()`.

## A pattern AND a place

A finding needs a pattern rule matched at a place the run read:

| Rule | Pattern |
|---|---|
| `connection-string` | `AccountKey=`, `SharedAccessKey=`, `Password=`, `Pwd=`, `client_secret=` with a literal after it; a password in a URL, `scheme://user:<password>@host` or `scheme://:<password>@host` (under a command-line key it is `command-line`) |
| `sas` | a shared access signature: `sig=` with 16 or more characters |
| `jwt` | a signed token: three base64url parts, the first two JSON (`eyJ...`), with a signature |
| `pem` | a private key block (`-----BEGIN ... PRIVATE KEY-----`); a certificate is public and is not one |
| `key-prefix` | a key with a known issuer's prefix (cloud access keys, source-hosting and package tokens, chat and payment API keys) |
| `basic` | a `Basic` literal that decodes to `user:password`; a backend's `authorization` with scheme Basic; `authentication-basic`'s `password` |
| `bearer` | a `Bearer` literal of 20 or more characters |
| `high-entropy` | base64 or hex of 32 or more characters with the spread of a key, **only where credentials are kept**: under a credential's name, as the value of a name/value pair (a named value, an app setting, a variable), in a header or query parameter a policy sets, in a URL's query parameter named for one (`?code=`, `&key=`, `?access_token=`), or under `credentials`; never a public certificate or public key |
| `logged-header` | a logging setting that writes `Authorization`, an API-key, subscription-key, functions-key or access-key header (`access_key`), a token or token-id header (`token_id`) or a cookie, unmasked, to its store |
| `command-line` | a password given on a command line, **only under a command-line key** (`ProcessCommandLine`, `InitiatingProcessCommandLine`, `CommandLine`, `appCommandLine`, `command_line`), in a log or a configuration read: `net user <name> <password>`; `net use <share> <password>`, the password before or after `/user:` or `/u:`; a tool's own switch, only after that tool's name (`sqlcmd`/`osql`/`bcp -P <password>`, `-P<password>` or `-P"<password>"`, `psexec`/`paexec -p` (1 to 5 digits are a port), `plink`/`pscp`/`psftp`/`putty -pw`, `schtasks /p` and `/rp`, `cmdkey /pass:`, `wmic /password:`, `mysql -p<password>`, the password of `curl`/`wget -u`, `-u<user:password>`, `--user` or `--proxy-user user:password`); `ConvertTo-SecureString <password> -AsPlainText`; `scheme://user:<password>@host`. A switch of any other tool whose name ends in a credential word (`--password`, `-AdminPassword`, `/password:`, `--passphrase`, `-ClientSecret`, `--api-key`, `--token`, `-AccessKey`; never `-PasswordNeverExpires`, `-TokenType`, `--password-file`, `--token-url`, `--no-password`, `--without-`, `--skip-`, nor a value of 1 or 2 characters) is a finding too, but only its name says it holds a credential (a browser's channel token, `docker build --secret id=x,src=path`), so it is `name-hint`, for its owner to confirm. A bare `-p` with no known tool is a port, a path or a flag, and a variable or expression (`$cred`, `%PASS%`, `(Get-Secret x)`, `@file`) is not a value. **A command line is never saved from a log: this rule records a finding for the forms it knows, and other forms (`7z -p`, `reg add ... /d`, `openssl -passout pass:`, a webhook's secret path) leave no finding.** In the briefing and the technical companion, a CONFIRMED one is counted apart from stored values: typed on a command line and recorded in a process log |

In a log row only the strong patterns count (the first seven), and `command-line` under a command-line key: a
high-entropy value in a log is a correlation id or a hash more often than a key. A command line in a log is never
saved: no pattern set finds every way a password can be typed, so the line is replaced by `[command line: <n> chars;
not saved]`, followed by the marker of each credential found in it, and nothing else of it is kept. A configured
start-up command (`appCommandLine` in a configuration read) is configuration: only its credentials are replaced.
`cleartext.py check` fails a saved log read or a file under `data/derived/` that still holds a command line whole,
naming the element and its length, never its text; `cleartext.py scrub` replaces it in a read, and a derived file
is written again by the script that made it.

**Not clear text:** a reference to a vault or secret store (`{{named-value}}`, `@Microsoft.KeyVault(...)`, a Key Vault
secret identifier, `$(variable)`, `${{ secrets.X }}`, a template parameter), a policy expression (`@(...)`), a
placeholder (`<password>`, `***`, `xxxx`, anything marked example, placeholder or redacted), a hash, thumbprint, etag,
digest or certificate field, a GUID, a URL or a resource id.

**A name hint alone needs owner confirmation, never critical.** A value under a credential's name (password, secret,
token, key, ...) that matched no pattern is `name-hint`: NOT ASSESSED, "needs owner confirmation", closed by the owner
saying whether it is a credential, from their own records. So are bodies logged (`logged-body`): whether the bodies
carry credentials is the owner's to say; and a credential-named response header logged (`logged-response-header`).
A scheme word before a reference (`Bearer {{token}}`, `Basic @(...)`), references joined by punctuation, a cache
entry's key and a rate limit's counter key are not values at all. The owner's answer is recorded as the item's `owner` check (`confirms` true
or false, with its source); never by trying the value.

## Logging is settled from configuration

Whether credentials are written to a log is read from the logging setting (an API Management diagnostic's frontend
and backend, request and response: `headers`, `body.bytes` and `dataMasking`), never by querying the log for header
values. A header masked (`Hide` or `Mask`) is not logged in clear text. A direction's header list is one setting, so
it is one place, naming the credential headers it logs. A request's credential headers (Authorization, a
subscription or API key, a token, Cookie) are `logged-header`. A response carries a credential only in `Set-Cookie`,
which is `logged-header` too; another credential-named header logged on a response is `logged-response-header`,
NOT ASSESSED until its owner says whether responses carry one.

## Never used, tested or validated

Nothing found is used, tested or validated: no sign-in, no call with it, no check that it still works. Every finding
says "readable in clear text at <place>; whether it still works was not tested".

## The gate's clear-text set

`cleartext.py ledger <project>` (in the build, before the gate) puts one item per object, place and rule into
`data/derived/scope.json` as `"kind": "clear-text"`, in the set `clear-text`. `in_scope.py` classifies it
(`references/in-scope.md`, "Clear-text credentials"):

1. **Found:** its place was read in this run and a pattern rule matched (`location`).
2. **Still there:** a read within 7 days of the run's read time still shows it (`present`).

CONFIRMED is both. The word for it is **"readable in clear text"**: never "exposed to the threat", "exposed",
"compromised", "stolen" or "leaked". `check_scope.py` accepts the set and refuses a clear-text item in a VEX statement,
in the threat's answers (`assets`, `identities`, `indicators`, `exposed_then`), in a message's assets and in any
exposure count; a sentence that says readable in clear text counts the clear-text set, and one that calls it exposed or
compromised fails.

## Reporting

- **`technical.md`:** its own section, "Clear-text credentials found while hunting", written by `cleartext.py report`
  between `<!-- clear-text:begin -->` and `<!-- clear-text:end -->` on every build: how many values and reads were
  classified, the counts by class, one row per place (label, severity, place, element, rule, length, entropy band,
  found, still there, class), each CONFIRMED one "readable in clear text at <place>; whether it still works was not
  tested", and what closes each. CRITICAL is the severity of a CONFIRMED one and of nothing else.
- **`briefing.md`:** one line in "Should you be concerned?" (at the end of the briefing when it has no such section),
  in plain words: how many, that each is a finding of its own, that nobody tried them, where the companion lists them.
  A logging setting is "set to write" a credential into a log, whenever a call carries one, never said to send one:
  it holds no value, no log is read, and a gateway that served no call wrote nothing (1.21.3).
- **The incident-response answers:** an extra question with `"gate": "clear-text"`, numbered after the last standard
  one: "Is a credential readable in clear text in what this run read?", `yes_means` "a credential sits as plain text
  where anyone who can read that place can take it; it is replaced at its issuer and moved to a vault",
  `no_means` "none was found in what this run read; that is not the same as none existing". Its answer lists every
  CONFIRMED one by label under `clear_text` (YES when the ledger holds one; NO or NOT PROVEN otherwise), and nothing
  under `assets`, `identities`, `indicators` or `exposed_then`. Any other answer that lists `clear_text` fails.
- **The messages:** one precaution message per area of ownership (the team that owns the places), area `hygiene`,
  kind `precaution`, listing its places by label under `clear_text`: "as a precaution, in case anyone who could read
  it took it, replace it at its issuer and move it to Key Vault". Every CONFIRMED one is in a message when messages
  are drafted.
- **`appendix.md`:** the object id and element of each place, by label, generated, never typed. A threat model or a
  network detection search on its own, with no technical companion, gets the section with its places in a generated
  `appendix.md`.

The values are in none of them: `cleartext.py check <project>` (in the build, before anything goes to `dist/`) fails
when a saved read, a derived file, a published document or `dist/openvex.json` holds one, and names the file, the
element, the rule and the length, never the value. Reads saved before 1.21.0 are mended with `cleartext.py scrub
<project>`, which says when a read was in the project's git history (earlier commits still hold the value; rewriting
that history is the owner's decision).

## A finding does not stop the run; a sign of use does

Finding a credential readable in clear text does not stop the run: it is reported as above. A sign that one was used
(a real indicator: a sign-in or call with it from somewhere it should not be) does stop the run, as any real indicator
does: stop, tell the user plainly, preserve the evidence, do not remediate.

## The organisation's own testing tools

The profile's own security tooling stays excluded as before (`references/tenant-assessment.md`): its test payloads
and probes are not an attacker's, and a value the tooling planted to test detection is not a credential of ours. As
before, an exclusion rests on an identifier the profile records for the tool (its app or service-principal id, its
source addresses, its repository), never a name, and is counted, never dropped: the analyst lists each such place in
`data/curated/clear-text-own-tooling.json` (`{"exclude": [{"object", "path"?, "tool", "match"}]}`, `match` the
recorded identifier it matched), and the gate shows it NOT IN SCOPE, "our own security testing, excluded as before".

## What it does not claim

- No evidence of a credential readable in clear text is not the same as none existing: only what the run read was
  classified, and a value under a name the run does not recognise and matching no pattern is not found.
- A random key is found by its shape only when it has a digit as well as both cases (a long camelCase name has
  none): about one random key in 250 of 32 characters, and one in 1,700 of 44, has no digit and is found only under a
  credential's name, as NEEDS OWNER CONFIRMATION.
- Readable in clear text is where a credential sits as plain text at the read, not that anyone took it or used it.
- Whether a credential still works was not tested, so a CONFIRMED one may be expired or revoked at its issuer.
