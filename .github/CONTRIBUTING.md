# Contributing to Boundgate

Thank you for considering an issue report or a pull request.

## Issue reports

* Search the open and closed issues first. Adding details to an existing issue helps more than a new one.
* Use the issue forms: **Bug report** or **Feature request**. Blank issues are disabled.
* The firewall's problem reporter prepares a bug report for you, with the version and a redacted log
  summary. Review the text before you submit it.
* Report every problem with Boundgate here, also when you think it comes from an upstream component.
  We reproduce it and forward genuine upstream defects ourselves.
* Never report security vulnerabilities in public. See [SECURITY.md](SECURITY.md).

## Pull requests

* Open an issue first for anything beyond a small fix, so the approach can be agreed before you write code.
* Base your work on the `boundgate` branch. The `master` and `stable/*` branches mirror the upstream
  project and are never changed here.
* Keep changes to upstream files to the minimum needed. New functionality belongs in new files where the
  code structure allows it; this keeps upstream merges simple.
* Follow the style of the surrounding code (PSR-12 for PHP, PEP 8 for Python).
* Use clear, professional wording in the user interface: plain English, no abbreviations the user has to
  guess, no jokes.
* Describe how you tested the change (version, platform, steps).
* State whether AI tools were used, and to what extent.

## Licence

Boundgate is distributed under the BSD 2-Clause licence. By submitting a contribution you agree that it
is licensed under the same terms. Keep existing copyright notices; new files carry a BSD 2-Clause header
with the copyright line `Copyright (c) <year> Boundgate contributors`.
