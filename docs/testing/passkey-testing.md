# Trying passkeys

In the [local environment](local-full-stack-environment.md), with your own browser and device. Browsers allow passkeys on `http://localhost` without TLS, and only there: not on
`127.0.0.1`, and not on the address of your machine in the network.

## Make one

1. Open <http://localhost:3000>, sign in as `vera` with `fieldnote-local-only`.
2. *Security*, *Passkeys*, *Manage*, then the button at the top. It leads to Wardreeve's own page: an application never sees a passkey being made.
3. *Add a passkey* there. The browser asks where to keep it:

| Where | What happens |
|---|---|
| Windows Hello, Touch ID | Face, finger or PIN |
| Browser or password manager | It asks itself |
| Phone | Shows a code to scan. Needs Bluetooth on both |
| Security key | Insert and touch; it may ask for a PIN |

4. Give it a name, go back to Fieldnote, sign out, and choose *Sign in with a passkey*. No name and no password are needed.

## What to try, and what must happen

| Try | Expected |
|---|---|
| Cancel the browser's question | You are back on the page and can try again or use the password |
| Open the confidential document as `olivia` with a passkey | It opens: a passkey with PIN or finger is two factors. With the password alone it asks for more |
| Add the same device twice | Refused by the browser |
| Remove a passkey, then use it | The sign-in is refused, although the browser still offers it. Delete it in the browser too |
| Remove the last way to sign in | Refused |
| Lose everything | *Forgot your password?* sets a new password; a second factor is still asked for. An administrator can remove all sign-in methods in the console |

## No device at hand

Chrome and Edge have a virtual one: developer tools (F12), *More tools*, *WebAuthn*, *Enable virtual authenticator environment*, protocol `ctap2`, transport `internal`, both boxes for
resident keys and user verification. It lives until the tab is closed.

`.\test.ps1` uses the same in a real browser: adding, naming, signing in, sending a used answer again, removing, and trying the removed one. In this repository
`TestConsole` and `TestSignInPages` do so for the console and the pages.

## What was tried, and what was not

Tried in every run: Chrome or Edge with a virtual authenticator, with and without verification of the person. **Not tried by us: hardware keys, phones, Windows Hello, Touch ID, Firefox,
Safari.** Each time you try one, an entry with date, device and browser in [compatibility](../compatibility.md) helps the next person. The maker of a key is not checked
([why](../adr/035-what-was-examined-and-left-out.md)).
