# From a pattern match to an incident decision

Imagine that a change to a CI configuration contains a string resembling a Slack bot token. The next commit removes it. A reviewer wants to know whether the string was real, whose access it represented and whether anyone used it.

This is a conceptual example. Slack tokens are outside the scanner's current rules.

| Question | Useful evidence | What remains uncertain |
| --- | --- | --- |
| Where did it appear? | A path, object ID and containing commit in a local repository | Other clones, build logs and copies may differ. |
| Who committed the file? | Recorded Git author and committer fields | Both fields are configurable. The value may have been inherited from an earlier commit. |
| Which identity could it represent? | The authorised owner's installation inventory and app configuration | A plausible prefix alone cannot establish which installation issued it. |
| What could that identity do? | Approved scopes, membership and workspace policy | A grant alone cannot prove that a particular action took place. |
| Was it used? | Relevant audit records reviewed by the responsible team | Missing events can reflect logging coverage or retention limits. |

A Slack bot token represents an app installation. A person who edited the file could be different from the person administering the app. A service account may have committed the change. Those distinctions matter when routing an incident. See Slack's [token types](https://docs.slack.dev/authentication/tokens/) and [OAuth grants](https://docs.slack.dev/authentication/installing-with-oauth/).

## A useful private handoff

A short report can say *“A candidate appeared in the CI configuration in two historical snapshots. The current snapshot is clean. The installation, validity and use remain unconfirmed. The application owner has been notified.”* Share only the minimum supporting metadata with authorised responders.

For real exposures, follow the [handling guidance](../SECURITY.md). The scanner's job ends at describing the local evidence.
