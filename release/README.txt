urbex @VERSION@
Explore everything. Understand anything.

Search and chart your logs, CSV and JSON files, on your own computer.
Nothing to install, no account, and nothing is sent anywhere.


START

  Windows   Double-click urbex.exe. This version is not signed: if Windows shows
            "Windows protected your PC", choose "More info", then "Run anyway".
  Linux     ./urbex
  macOS     xattr -d com.apple.quarantine urbex
            ./urbex
            The first line is needed because this version is not signed.

Your browser opens, already signed in. Drop files on the page and search.
Close the window, or press Ctrl+C, to stop urbex.

Everything is kept in the folder "urbex-data", next to the program. To move
urbex, stop it and copy both. To remove it, delete both.


MODULES

  A module adds a tab, pages and what they need. In urbex, open Administration,
  then Apps, and drop the file there.

  modules/urbex_sqlserver.tgz   What SQL Server is doing, second by second, with
                                its execution plans. It needs a login on the
                                server: see README.md inside the file.

  To make your own, or have an AI make it:
  https://github.com/INTARYNX/urbex-front/blob/main/AGENTS.md


GOOD TO KNOW

  - This is a first version: keep your original files.
  - Only this computer can open urbex.
  - Anyone who can read the folder "urbex-data" can read your data.

Source code and documentation: https://github.com/INTARYNX/urbex
MIT licence, see LICENSE.txt. Libraries inside: THIRD-PARTY.txt.
urbex is not affiliated with Splunk. Splunk is a trademark of its owner.
