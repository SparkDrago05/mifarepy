# Changelog

All notable changes to mifarepy are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Expanded the Windows hardware guide with PL2303 driver installation, COM port
  checks and fixes for missing, busy and incorrectly identified ports.
- Repeatable `mifarepy dump --sector N` option to read selected sectors only;
  unselected blocks remain empty in the saved dump.

## [3.7.0] - 2026-12-08

Door access, and guidelines for contributors. The door example was run on a
PROMAG PCR310U (firmware `PGM0487 V1.4R0`): enrol, open, revoke, re-enrol and
reset.

### Added
- Tutorial "Door access controller" and `examples/13_door_access.py`: per-card
  keys, an allow-list with days, hours and end dates, instant revocation, a
  log of every attempt, and a stand-in for the door relay (`demo` runs it on
  the simulator).
- Contributing guide section "AI-assisted contributions": AI tools are
  welcome, contributors stay responsible for what they submit, and hardware
  results must come from real, unedited runs. Pull-request template
  checklist; the hardware-report form asks to confirm a real run.
- Contributing guide section "Test on your hardware"; pinned GitHub issues
  asking for `mifarepy selftest` reports from MIFARE Classic 4K cards and from
  readers other than the PCR310U.
