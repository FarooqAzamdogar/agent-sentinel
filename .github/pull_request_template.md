A security problem does not go into a pull request: send it to the private channel that SECURITY.md describes. Do not paste secrets.

## What this changes, and why

## Checklist (CONTRIBUTING.md, "Pull requests")

- [ ] One change per pull request, with tests.
- [ ] All tests pass on your machine, on Python 3.10 and on a newer version. CI runs them on Linux, Windows and macOS.
- [ ] If you change behaviour that users see, update GUIDE.md (and README.md, when its short version says something about it) and add a line to CHANGELOG.md. If the change makes something stricter, add it to "Changes that may need action" there.
- [ ] If you add or change a defence, update SECURITY.md: what it guarantees, and what it does not do.
- [ ] The change keeps every one of the "Rules a change must keep" in CONTRIBUTING.md, or the pull request says which one it breaks and why.
