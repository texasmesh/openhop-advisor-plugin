# Using Advisor

Advisor reviews a MeshCore repeater over the mesh and tells you, in plain words, what looks wrong and what to change. It reads the repeater's status, neighbours and telemetry (and, if you choose an admin review, its settings), runs a set of rules against them, and lists the findings with the evidence behind each. It gives advice only: it never changes a setting for you.

Advisor reviews remote repeaters only. It never reviews the repeater it runs on. For what it is and how it protects your repeater, see the [README](../README.md).

## Before you start

- openHop Repeater 1.1.4 or newer, with Advisor installed and enabled.
- A MeshCore repeater that you operate, that openHop has heard advertise (or whose public key you have).
- For an admin review, that repeater's admin password. A guest review needs only the guest password, if the repeater has one.

## Setting it up

You do this once.

1. Open Advisor from openHop's **Plugins** page.
2. Choose **Connect**. Advisor asks openHop to create its own companion, named `Advisor`, bound to `127.0.0.1` on a free port. It never advertises on the mesh.
3. If the page says a restart is required, restart openHop and reload the page.

## Running a review

1. **Pick the repeater.** Advisor lists the repeaters openHop heard in the last 7 days. Type in the filter box to narrow the list. The page shows the full 64-character public key with the first 8 characters emphasised. Check them against your repeater. The page warns if two repeaters share a name, or if a name you reviewed before now has a different key.
2. **Choose the window.** Advisor samples the repeater's status for 1, 5 or 30 minutes. Longer windows give steadier rates. The page shows the airtime a review will use before you start.
3. **Choose the kind of review.**
   - **Guest** (the default) reads status, neighbours, telemetry and owner info.
   - **Admin** also reads the repeater's settings, so more rules can run. Advisor removes its own access afterwards.
4. **Enter the password and start.** The password goes from the page straight to openHop's login endpoint. Advisor never sees it.
5. **Watch.** The page shows the review as it happens. **Cancel** stops it at any point. After an admin review, whether it finishes, fails or is cancelled, Advisor removes its own access last.

### Watching a review

The review page shows what Advisor is doing, step by step, in seven phases:

1. **Log in:** Advisor's blank-password login, which tells it the role it got, the firmware level and the repeater's clock.
2. **Identify:** owner info (asked again once if the first reply is lost) and telemetry. The firmware version comes from owner info, or from the `ver` command if owner info is lost.
3. **Neighbours:** the repeater's neighbour table, plus Mesh Lens positions and path-ID collisions, and CoreScope's view of who hears it, if those are on.
4. **Settings:** admin reviews only. Each setting the firmware version supports is read.
5. **Watch the counters:** the remaining status samples across the window, with a countdown.
6. **Outside history:** CoreScope only: how well others have heard the repeater lately, and its noise, battery and clock history.
7. **Remove Advisor's access and confirm:** after an admin review, `setperm <its own key> 0`, then confirmation, then disconnect.

A phase that doesn't apply (settings in a guest review, outside history with CoreScope off) is shown as skipped, with a one-line reason. Each step shows what it asks and why, the exact request and reply (a command, or a CoreScope address with the key shortened), how long it took, and a **takeaway**: what Advisor concluded from it. A step that gets no reply says so. A retried exchange appears as a "retrying" row, followed by "(retry 1 of 2)" and "(retry 2 of 2)" rows.

Beside the steps, the **What it has learned so far** board collects the takeaways by topic: radio, traffic, links, settings, path IDs, and power and clock. Early entries are marked provisional. When the review ends, the board becomes the report, with final severities.

## Reading the findings

When the review ends, the report starts with a **Start here** line: the first problem, else the first check, else "Nothing to change". Findings follow, most serious first.

| Severity | Meaning |
|---|---|
| **Problem** | Something is very likely wrong, such as forwarding turned off. |
| **Worth checking** | Worth a look. It may be fine for your site. |
| **Not enough data** | Advisor couldn't tell: the data was missing, the firmware is too old, or the review was guest and the rule needs settings. |
| **Fine** | Checked, and nothing to do. |

Each finding gives a plain explanation, the evidence (the numbers behind it), the source of each fact (repeater, Mesh Lens or CoreScope), and where the rule comes from: a firmware source file, or a **rule of thumb**. Rule-of-thumb findings use a threshold that is judgement, not a firmware fact. Treat them as hints.

Where a fix is a setting, the finding shows the command, for example `set txdelay 0.5`. Copy it and run it yourself on the repeater's CLI, through a login, a serial connection or the repeater's own app. Advisor never runs it for you. To see the effect, run another review afterwards.

Advisor gives advice only. Some settings affect legal operation: you are responsible for your radio staying within the rules for your band, including duty-cycle limits, whatever Advisor suggests.

## Settings

Advisor's **Settings** tab has two parts: the companion and the context sources.

### Companion

| Setting | What it does |
|---|---|
| **Connect** | Creates Advisor's own companion in openHop (see [Setting it up](#setting-it-up)). |
| **Rotate key** | Gives the companion a new identity on the mesh and deletes the old one. |
| **Remove the companion** | Deletes Advisor's key for good. Connect makes a new one. Saved reviews are kept. |

Rotate key and Remove are off while a review is running, and while Advisor still has admin access to a repeater that isn't confirmed removed (see [the admin access banner](#the-admin-access-banner)), because the old key is the one the repeater trusts.

### Context

Advisor can add facts from two other places. Every finding and every fact on the board is tagged with its source: **repeater**, **Mesh Lens** or **CoreScope**. Find these on the **Context** card.

| Setting | Default | What it does |
|---|---|---|
| **Use Mesh Lens data** | on | Reads the Mesh Lens plugin's runtime file on the same repeater, for node positions and path-ID collisions. |
| **Get outside context from CoreScope** | off | Asks a CoreScope server how others hear your repeater, and for its noise, battery and clock history. Pick `scope.txme.sh` or `analyzer.meshtexas.org` from the list, or type an `https` address. |
| **Save context settings** | | Saves the two switches and the server. |
| **Test** | | Asks the saved server for its stats and tells you whether it answered. It stays off until your changes are saved. |

**Order of trust.** The repeater's own data comes first. If Mesh Lens or CoreScope disagrees with what the repeater reports, Advisor uses the repeater's data. Outside data can only produce **Worth checking** and context, never **Problem**. The only commands it can lead to are `set path.hash.mode 1`, `set loop.detect <level>` and `clock sync`, and any value in a command comes from the repeater, not from outside data. A repeater that outside data says shares your path ID counts only if the data is corroborated.

**Mesh Lens** is a local, read-only file read. It stays on the repeater, and Advisor never writes to Mesh Lens. The file has to be less than 10 minutes old. The Context card shows whether Mesh Lens was found and how fresh its data is, and Advisor shows "not installed" or "stale" rather than guessing.

**CoreScope** is a public mesh analyser run by other people, under its own terms. When you turn it on, the page shows this notice beside the switch:

> Advisor sends the public key of the repeater you review to this CoreScope server. Anyone running it could learn which repeater you're checking, and slow lookups appear on its public /api/perf page. The server also sees your public IP address. Nothing else is sent: no passwords, no keys of your own.

## What it stores and sends

**Stored.** Each finished review is kept in Advisor's data folder: its snapshot, findings and the step-by-step record shown on the review page, at most 20 per repeater and 500 in all, oldest dropped first. Open a repeater's history to compare reviews or replay a review's steps. The file is readable only by the user openHop runs as. **Forget this repeater** deletes that repeater's history and **Forget all** deletes everything. The password is never kept. The repeater's location, if it reports one, is dropped before anything is stored.

**Sent over the mesh.** Short encrypted requests to the repeater you chose: login, status, telemetry, neighbours, owner info and, in an admin review, read-only settings commands. After an admin review, `setperm <Advisor's own key> 0`, which is the only write Advisor ever makes.

**Sent to openHop.** Advisor talks to openHop on this machine only: to create and remove its companion, list the repeaters openHop has heard, and pass your login. It contacts nothing else, unless you turn on CoreScope.

**Sent to CoreScope (only if you turn it on).** Advisor's service makes the calls, not your browser, and only to public addresses, over `https` with certificate checks. It follows no redirects.

- **What CoreScope sees.** The reviewed repeater's public key (in the address of each request), your public IP address, and the User-Agent `openhop-advisor/0.0`, and when you made the calls. Nothing else: no Advisor key, names, cookies or passwords.
- **How much.** At most 10 calls per review and 30 per hour. Test is limited to one every 10 seconds and 10 an hour, and 40 an hour counting everything. Answers are cached in memory for 10 minutes.
- **Retries.** A timeout, connection failure or server error (HTTP 5xx) is retried after 0.5 s, then 1 s (at most twice per lookup), inside the 20-second budget. Each attempt counts as a call. A connection that still fails after retries stops the lookups; a slow or failing endpoint moves on to the next.
- **What you see.** "Nothing on record" answers, such as no noise history because the repeater doesn't report as an observer, or no battery history, are neutral notes, not failures. Lookups skipped because the call budget is used show as "not needed". Heard-by data is used per observer, for example "heard by 1 observer, median +12 dB, 6009 packets", and link asymmetry prefers each observer's median SNR.
- **If it fails.** A slow, unreachable or unfamiliar CoreScope never fails the review. The affected findings say "not enough data". Lookups run alongside the mesh review, and Advisor never waits on CoreScope before it removes its own access.
- **Cleared when you leave.** Changing the instance, turning CoreScope off, or using Forget clears the cached answers.

Licences, credits and the full list of what leaves the repeater are in [Licenses and data](ATTRIBUTION.md).

## Limits

Each review uses the mesh, so Advisor limits itself.

- Up to 45 short requests per review, retries included.
- One review at a time.
- At most 6 reviews an hour.
- At most one review per repeater every 10 minutes.

**Local repeaters wait less.** If Advisor's companion has a known direct route with 0 hops to the repeater, the 10-minute wait and the 6-an-hour cap don't apply. Instead, such reviews count against their own cap of 20 an hour, because a repeater with no stored path back to Advisor floods its replies, so "local" isn't guaranteed. Advisor's service checks the route itself from the companion's stored route, never from the page. One review at a time and the 45-request cap still apply. A repeater's first review counts normally, since its route isn't known yet. The page says which limit you hit and when it clears.

**Retries.** A request that gets no answer is retried after 1 s, then 2 s (at most twice), only when the route to the repeater is known, so the retry goes direct and never floods the mesh. Every attempt counts toward the 45 requests. The login and the access-removal steps keep their own handling. A phase stops early after 3 requests in a row fail all their retries.

## The admin access banner

MeshCore remembers an admin login by saving the logging-in key as a permanent admin. After an admin review Advisor runs `setperm <its own key> 0` on the repeater to delete that entry. The repeater's own "OK" reply to `setperm` counts as proof, but only under strict conditions: the reply must be exactly `OK`, must answer that command in the same session, and must be newer than the session's login. Advisor sends the command once more if it gets no reply. Without an "OK" it logs in again with a blank password to confirm. It keeps a ledger until one of those confirms removal. Not getting a reply is normal on some firmware, so the blank-password login is still the fallback.

If the page shows **Advisor may still have admin access on** a repeater, the removal isn't confirmed yet. Advisor retries when the service starts and before each review. To remove access by hand, run this on the repeater's CLI, with the key the banner shows:

```
setperm <advisor key> 0
```

Then press **Retry now**, or just run another review. The banner clears when a blank-password login is refused or comes back non-admin. If the repeater can't be reached any more (it was retired, or moved off the mesh), and you have removed the access yourself, press **I removed it myself** to stop tracking it.

## When something goes wrong

**My repeater isn't in the list.** openHop has to have heard its advert in the last 7 days. Paste its 64-character public key into the **Or paste its public key** field instead. Advisor then needs a route to it, so a repeater that is out of range will time out.

**Login failed.** Check the password and that you chose the right review kind: an admin review needs the admin password. A wrong password and an unreachable repeater look the same from here. Check the key too: Advisor logs in only to the exact key you picked.

**"Another client took the companion."** Something else connected to Advisor's companion port while a review ran. Advisor stops, and keeps its ledger if the review was an admin one. Nothing else should use that port. Check what is on it, then retry. If you rotated the key or removed the companion mid-review, this is expected.

**Firmware too old.** Some checks need newer firmware: noise floor 1.7.0, receive errors 1.12.0, loop detection 1.14.0, scoped flood limits 1.16.0. Older repeaters show those findings as unknown. Advisor does not check for new firmware.

**CoreScope says it can't help.** Test says why in a category: not a public address, can't connect, certificate problem, timed out, not a CoreScope server, answer too large, or not found. "Not found" on a review means CoreScope doesn't know the repeater. Reviews still finish without it.

**Mesh Lens shows as stale or not installed.** Advisor reads Mesh Lens only if it is installed on the same repeater and its data is less than 10 minutes old. Otherwise the findings that need it say "not enough data".

**Everything under settings is unknown.** The review was a guest review. Run an admin review to check settings.

**A review won't start.** See [Limits](#limits). The page says which limit you hit and when it clears.

**Some steps say they are missing.** A step that gets no reply is skipped and listed as missing, and the review continues. Requests are retried first. After 3 requests in a row fail all their retries Advisor gives up on that phase. A weak or busy link causes this. Try again later.

**The page says Advisor may still have admin access.** See [the admin access banner](#the-admin-access-banner).
