# Advisor operator guide

How to review a MeshCore repeater with Advisor, read the findings, and fix what it finds. For what Advisor is and how it protects your repeater, see the [README](../README.md).

## Before you start

- openHop Repeater 1.1.4 or newer, with Advisor installed and enabled (see the README).
- A MeshCore repeater that you operate, that openHop has heard advertise (or whose public key you have).
- For an admin review, that repeater's admin password. A guest review needs only the guest password, if the repeater has one.

Advisor reviews remote repeaters only. It never reviews the repeater it runs on.

## Set up (once)

1. Open Advisor from openHop's **Plugins** page.
2. Choose **Connect**. Advisor asks openHop to create its own companion, named `Advisor`, bound to `127.0.0.1` on a free port. It never advertises on the mesh.
3. If the page says a restart is required, restart openHop and reload the page.

**Rotate key** gives the companion a new identity, and **Remove the companion** deletes it. Both warn you first if Advisor still has admin access to a repeater (see [the banner](#the-admin-access-banner)), because the old key is the one the repeater trusts.

## Run a review

1. **Pick the repeater.** Advisor lists the repeaters openHop heard in the last 7 days. Type in the filter box to narrow the list. The page shows the full 64-character public key with the first 8 characters emphasised. Check them against your repeater. The page warns if two repeaters share a name, or if a name you reviewed before now has a different key.
2. **Choose the window.** Advisor samples the repeater's status for 1, 5 or 30 minutes. Longer windows give steadier rates. The page shows the airtime a review will use before you start.
3. **Choose the kind of review.**
   - **Guest** (the default) reads status, neighbours, telemetry and owner info.
   - **Admin** also reads the repeater's settings, so more rules can run. Advisor removes its own access afterwards.
4. **Enter the password and start.** The password goes from the page straight to openHop's login endpoint. Advisor never sees it.
5. **Wait.** The page shows progress and an estimate. **Cancel** stops the review at any point. After an admin review, whether it finishes, fails or is cancelled, Advisor removes its own access last.

A review sends up to 45 short requests over the mesh. Advisor runs one review at a time, at most 6 an hour, and at most one per repeater every 10 minutes.

## Read the findings

The report starts with a **Start here** line: the first problem, else the first check, else "Nothing to change". Findings follow, most serious first.

| Severity | Meaning |
|---|---|
| **Problem** | Something is very likely wrong, such as forwarding turned off. |
| **Worth checking** | Worth a look. It may be fine for your site. |
| **Not enough data** | Advisor couldn't tell: the data was missing, the firmware is too old, or the review was guest and the rule needs settings. |
| **Fine** | Checked, and nothing to do. |

Each finding gives a plain explanation, the evidence (the numbers behind it), and where the rule comes from: a firmware source file, or a **rule of thumb**. Rule-of-thumb findings use a threshold that is judgement, not a firmware fact. Treat them as hints.

Where a fix is a setting, the finding shows the command, for example `set txdelay 0.5`. Copy it and run it yourself on the repeater's CLI, through a login, a serial connection or the repeater's own app. Advisor never runs it for you. To see the effect, run another review afterwards.

Advisor gives advice only. Some settings affect legal operation: you are responsible for your radio staying within the rules for your band, including duty-cycle limits, whatever Advisor suggests.

## The admin access banner

MeshCore remembers an admin login by saving the logging-in key as a permanent admin. After an admin review Advisor runs `setperm <its own key> 0` on the repeater to delete that entry. It does not trust the repeater's "OK". It logs in again with a blank password to confirm, and keeps a ledger until it has.

If the page shows **Advisor may still have admin access on: <repeater>**, the removal isn't confirmed yet. Advisor retries when the service starts and before each review. To remove access by hand, run this on the repeater's CLI, with the key the banner shows:

```
setperm <advisor key> 0
```

Then press **Retry now**, or just run another review. The banner clears when a blank-password login is refused or comes back non-admin. If the repeater can't be reached any more (it was retired, or moved off the mesh), and you have removed the access yourself, press **I removed it myself** to stop tracking it.

## History and forgetting

Each finished review is kept in Advisor's data folder: its snapshot and findings, at most 20 per repeater and 500 in all, oldest dropped first. Open a repeater's history to compare reviews. The file is readable only by the user openHop runs as.

- **Forget this repeater** deletes that repeater's history.
- **Forget all** deletes everything.

The password is never kept. The repeater's location, if it reports one, is dropped before anything is stored.

## Troubleshooting

**My repeater isn't in the list.** openHop has to have heard its advert in the last 7 days. Paste its 64-character public key into the **Or paste its public key** field instead. Advisor then needs a route to it, so a repeater that is out of range will time out.

**Login failed.** Check the password and that you chose the right review kind: an admin review needs the admin password. A wrong password and an unreachable repeater look the same from here. Check the key too: Advisor logs in only to the exact key you picked.

**"Another client took the companion."** Something else connected to Advisor's companion port while a review ran. Advisor stops, and keeps its ledger if the review was an admin one. Nothing else should use that port. Check what is on it, then retry. If you rotated the key or removed the companion mid-review, this is expected.

**Firmware too old.** Some checks need newer firmware: noise floor 1.7.0, receive errors 1.12.0, loop detection 1.14.0, scoped flood limits 1.16.0. Older repeaters show those findings as unknown. Advisor does not check for new firmware.

**Everything under settings is unknown.** The review was a guest review. Run an admin review to check settings.

**A review won't start.** Advisor allows one review at a time, 6 an hour, and one per repeater every 10 minutes. The page says which limit you hit and when it clears.

**Some steps say they are missing.** A step that gets no reply is skipped and listed as missing, and the review continues. After 3 timeouts in a row Advisor gives up on that phase. A weak or busy link causes this. Try again later.

**The page says Advisor may still have admin access.** See [the banner](#the-admin-access-banner).
