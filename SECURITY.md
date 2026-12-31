# Reporting a security problem

Please report it privately, through this repository’s **Security → Report a vulnerability** page. Don’t open a public issue.

These count as security problems in Reach:

- a secret, or part of one, in any output, saved file, report, image or error
- anything other than counts in a share card
- a network connection, or a program started by Reach
- a key file opened, or a file read that isn’t in [the list](docs/what-reach-reads.md)
- an existing file replaced or followed through a link
- a name in a settings file that adds a link, a command or a second message to a pull request check
- the GitHub Action running a download that doesn’t match its SHA-256
- a report page that runs code or loads something from elsewhere

Use made-up secrets in your example. Don’t send us a real scan.
