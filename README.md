# Linux Outdated Software Scanner

A Python tool for Linux that lists software with newer versions available.
It only reports. It never installs or changes anything.

## Supported package managers
apt (Debian, Ubuntu, Kali), dnf (Fedora, Red Hat, Rocky, Alma),
pacman (Arch, Manjaro), zypper (openSUSE).

## Features
- Detects the package manager automatically
- Shows installed and available versions side by side
- Security updates listed first (apt and dnf)
- Optional known-vulnerability lookup using the free OSV database
- Optional JSON report

## Setup
pip install requests

## Usage
python outdated_software_scanner.py
python outdated_software_scanner.py --json report.json
python outdated_software_scanner.py --cve --cve-limit 10

## Limits
- The vulnerability lookup is best effort. It works for Debian, Ubuntu,
  Rocky and Alma, and package names may not always match the database.
- Security flags are not available on pacman or zypper yet.
- A list of updates is not a full vulnerability scan.
