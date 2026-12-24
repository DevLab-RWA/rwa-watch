# Security policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub: open the repository's **Security** tab and choose
**Report a vulnerability**. Do not open a public issue, pull request or discussion for a security
problem.

Include the version, the rule, the chain, the token address, the block, the result you got and the result you
expected. Never attach your settings with keys in them. You should get a first response within a week. Fixes go into
the next release; older releases do not get backported fixes.

## What counts as a vulnerability

- A change that a rule covers happens, the check ends without an error, and there is no event.
- An event is lost after it was found, or marked as delivered when it was not.
- A key, token, secret or the address of a node or recipient appears in the output, a log, a metric or an event.
- Text from a contract mentions people, hides a link or controls the terminal or the chat.
- A contract or a downloaded document makes the program crash or use unbounded time or memory.
- A link from the chain makes the program reach a private network.
- The program contacts an address other than the nodes, the recipients and, with `fetch`, the disclosure link.

The cases listed under Limitations in the README are known. Errors of rwa-inspect belong to
[its repository](https://github.com/DevLab-RWA/rwa-inspect).
