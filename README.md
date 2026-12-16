# HCP Terraform user token inventory

> **⚠️ WARNING: This tool does not list all user tokens in an organization.**
> **It reports only the tokens of the one user whose API token is supplied, so
> each user must run it themselves, with their own user token. It cannot
> inventory or revoke other users' tokens, and an administrator cannot run it
> on behalf of a team.**

List all token metadata for the HCP Terraform user associated with a user API
token, sorted by expiration time (or by creation time with `--sort created`).
The report starts with identifying details: the user's username, email, and ID,
when and where the report was generated, the cutoff, and SHA-256 hashes of the
script and of the API response. Each token row then shows the token's ID,
description, creation time, last-used time, expiration time, and status
(`active` or `expired`). Tokens created before the start of the cutoff date
(`CUTOFF_DATE`, in the computer's local time zone) are marked with `*`, flagged
in the last column, and highlighted in color when printed to a terminal (set
`NO_COLOR=1` to disable color). A summary line shows the total and the number
before the cutoff.

There are three ways to get the inventory:

- [Bash script](#bash-script): `user-token-inventory.sh` (macOS, Linux)
- [PowerShell script](#powershell-script): `user-token-inventory.ps1` (Windows, macOS, Linux)
- [Manual procedure](#manual-procedure-ui) in the HCP Terraform UI

The cutoff date is defined once, as `CUTOFF_DATE` at the top of each script
(currently `2026-12-15`). Change it there, or override it per run with the
`CUTOFF_DATE` environment variable (or `-CutoffDate` in PowerShell), for example
`CUTOFF_DATE=2027-01-01 bash user-token-inventory.sh`.

## Example output

The sample below uses fictional data and is shown as printed to a terminal,
where the rows marked with `*` are highlighted. The cutoff date is 2026-12-15.

```text
HCP Terraform user token report
User:                 jdoe <jdoe@example.com>
User ID:              user-Zk4PqW8nTfRb2LcX (auth method: hcp_sso, SSO login: true)
Generated (UTC):      2026-12-15T23:22:27Z on jdoe-macbook.local by jdoe
Cutoff:               2026-12-15 00:00 EST -0500 = 2026-12-15T05:00:00Z
Script SHA-256:       402262d2330b92fed6270eb440176dd1c1d15565fe5585165352b253e07a030b
API response SHA-256: b14ea2dd8aca8f0de118722dea7ac91c44bb6605b238db0caed612de793c8516

5 tokens total, 4 created before 2026-12-15 (marked with * and highlighted)

  ID                   DESCRIPTION          CREATED                   LAST USED                 EXPIRES                   STATUS   FLAG
* at-7Hq2LmXz9RtVw4Ba  old laptop           2025-02-11T15:42:08.114Z  2026-11-03T09:15:41.552Z  2026-12-10T00:00:00.000Z  expired  BEFORE 2026-12-15
* at-Bn5dKc8YpQe3JfUs  ci-pipeline          2025-12-01T13:05:27.903Z  2026-12-14T22:30:12.077Z  2027-03-01T00:00:00.000Z  active   BEFORE 2026-12-15
* at-Ld3FsP6oCy8WjEqA  personal automation  2026-06-20T18:48:30.265Z  -                         2028-06-20T18:48:30.265Z  active   BEFORE 2026-12-15
  at-Xw9TgR4aMv2ZhNcL  terraform login      2026-12-15T14:20:55.481Z  2026-12-15T14:21:03.220Z  2028-12-15T14:20:55.481Z  active   -
* at-Rj6UkH1tNb4DxZmG  -                    2024-09-05T10:11:12.001Z  2026-08-30T07:00:00.000Z  -                         active   BEFORE 2026-12-15
```

Rows are sorted by expiration: expired tokens first, tokens with no expiry
(`-`) last. Timestamps are in UTC for the PowerShell script and as returned by
the API for the Bash script; the cutoff itself uses local midnight. The hash
values above are placeholders.

## Evidence and integrity

The user details come from the HCP Terraform API for the token you supply, so
the report identifies the account the token actually belongs to rather than a
name typed by the person running it. The script refuses team and organization
tokens, whose account is a service user, not a person.

The report also records:

- **Who and where:** the operating-system user and host that generated it, and
  the UTC time.
- **Which script:** the SHA-256 of the script file, so a reviewer can confirm
  it is the unmodified script from this folder (`shasum -a 256 user-token-inventory.sh`).
- **Which data:** the SHA-256 of the exact API response the tokens came from.
- **Per token:** the ID of the user who created it (`created-by` in the JSON;
  `null` for older tokens the API does not attribute).

These make casual editing easier to spot, but a text or JSON report can still
be altered by someone with access to it, and the hashes can be recomputed by
the same person. For stronger evidence, have a reviewer run the script
themselves or watch it run, keep the screenshots from the
[manual procedure](#manual-procedure-ui) (including the profile page), and
store the exported file somewhere access-controlled.

## Bash script

### Requirements

- Bash, `curl`, `jq`, `column`, and `shasum` or `sha256sum`
- An [HCP Terraform user API token](https://developer.hashicorp.com/terraform/cloud-docs/users-teams-organizations/users#api-tokens)

### Usage

Enter your token without putting it in your shell history:

```bash
read -rs -p "HCP Terraform user token: " TFE_TOKEN; echo
export TFE_TOKEN
bash user-token-inventory.sh
unset TFE_TOKEN
```

Run these commands from this directory.

### Options

- `--sort created|expiry`: sort by expiration date (default) or creation date.
  When sorting by expiry, expired tokens come first and tokens without an
  expiry last.
- `--output FILE`: also write the report to `FILE` as JSON: a `report` object
  (user, time, host, cutoff, hashes, counts) and a `tokens` array with
  `before-cutoff` and `status` fields added to each token. The file is readable
  only by you, and an existing file is overwritten.
- `--json`: print that JSON to stdout instead of the table.
- `--cutoff-date YYYY-MM-DD`: override the cutoff date.
- `--revoke`: dry run; see [Revoking old tokens](#revoking-old-tokens).
- `--yes`: with `--revoke`, actually revoke the tokens.

For example:

```bash
bash user-token-inventory.sh --output tokens.json
```

## PowerShell script

### Requirements

- PowerShell 7 (tested on 7.7; Windows, macOS, or Linux)
- An [HCP Terraform user API token](https://developer.hashicorp.com/terraform/cloud-docs/users-teams-organizations/users#api-tokens)

### Usage

Enter your token without echoing it or saving it to history:

```powershell
$secure = Read-Host 'HCP Terraform user token' -AsSecureString
$env:TFE_TOKEN = [Net.NetworkCredential]::new('', $secure).Password
./user-token-inventory.ps1
Remove-Item Env:TFE_TOKEN
```

Run these commands from this directory.

### Options

- `-Sort created|expiry`: sort by expiration date (default) or creation date.
- `-OutputFile FILE`: also write the report to `FILE` as JSON (same structure
  as the Bash script's). An existing file is overwritten. On macOS and Linux
  the file is readable only by you.
- `-Json`: print that JSON instead of the table.
- `-CutoffDate YYYY-MM-DD`: override the cutoff date.
- `-Revoke`: dry run; see [Revoking old tokens](#revoking-old-tokens).
- `-Yes`: with `-Revoke`, actually revoke the tokens.

For example:

```powershell
./user-token-inventory.ps1 -OutputFile tokens.json
```

The JSON has the same fields as the Bash script's, but token timestamps are
normalized to UTC, and the script hash is of `user-token-inventory.ps1`.

## Revoking old tokens

Both scripts can revoke the active tokens created before the cutoff date.
Revoking is permanent and cannot be undone, so it takes two steps:

1. **Preview** (the default): add `--revoke` (`-Revoke` in PowerShell). The
   report gains an `ACTION` column showing `would revoke` for each token that
   would be revoked, and nothing is changed.

   ```bash
   bash user-token-inventory.sh --revoke --cutoff-date 2026-12-15
   ```

2. **Revoke**: after reviewing the preview, add `--yes` (`-Yes`).

   ```bash
   bash user-token-inventory.sh --revoke --yes --cutoff-date 2026-12-15 --output revoked.json
   ```

Safeguards:

- Only **active** tokens created **before** the cutoff are revoked. Already
  expired tokens are left alone.
- The token used to run the script is **never revoked** (`skipped (token in
  use)`), because it would cut off access, including for any automation using
  it. If the script cannot tell which token is in use, it refuses to revoke.
- `--yes` is rejected unless `--revoke` is also given.
- Each token's result (`would revoke`, `revoked`, `failed (HTTP ...)`,
  `skipped ...`) is shown in the table and recorded in the JSON (`revocation`
  per token, plus a `report.revocation` summary), so the export documents what
  was done. The recorded token list is the one from before revocation.
- If any revocation fails, the script exits with a non-zero status.

Revoking uses the HCP Terraform
[delete token endpoint](https://developer.hashicorp.com/terraform/cloud-docs/api-docs/user-tokens#destroy-a-user-token),
so only your own tokens can be revoked. Make sure nothing still depends on a
token before revoking it; check the last-used date first.

## Manual procedure (UI)

Use this to review tokens without scripts, and to capture a screenshot for
records or audits.

1. Sign in to [HCP Terraform](https://app.terraform.io/).
2. Click your user icon and select **Account settings**. The **Profile** page
   shows your username and email address; capture a screenshot of it first so
   the token list can be tied to the account.
3. Click **Tokens** in the sidebar, or go directly to
   <https://app.terraform.io/app/settings/tokens>.
4. The page lists your user tokens and their details, such as description and
   creation, last-used, and expiration dates. Compare each creation date with
   the cutoff date (2026-12-15) and note the tokens created before it.
5. Capture a screenshot of the list:
   - macOS: press <kbd>Shift</kbd>+<kbd>Command</kbd>+<kbd>4</kbd> and drag over
     the token list (use <kbd>Shift</kbd>+<kbd>Command</kbd>+<kbd>5</kbd> for
     more options).
   - Windows: press <kbd>Windows</kbd>+<kbd>Shift</kbd>+<kbd>S</kbd> and select
     the token list.
   Include the date and time (for example from the menu bar or taskbar clock)
   in each screenshot.
6. Save the image as `user-tokens-ui.png` and uncomment the line
   below so it appears here.

<!-- ![User tokens page in the HCP Terraform UI](user-tokens-ui.png) -->

Do not include token values in the screenshot; HCP Terraform only
shows a token's secret once, when you create it. To retire a token, revoke it
on that page after confirming nothing depends on it.

## Limitations

**This is not an organization-wide inventory. Each user must run the script (or
the manual procedure) for their own account.**

The [user tokens API](https://developer.hashicorp.com/terraform/cloud-docs/api-docs/user-tokens)
only lists tokens belonging to the authenticated user; it cannot inventory
another user's tokens or all users in an organization. Organization and team
tokens are not supported. The API does not return token secret values.
The scripts only read from `app.terraform.io` unless you use `--revoke --yes`
(`-Revoke -Yes`), and request the unpaginated token list.
