# Data files of earlier releases

A daemon of the previous release that is running during an upgrade keeps reading its core templates and list
files at their old paths (design.md, “Packages”, item “Removal and upgrades”). The packages ship them here
unchanged for one more release; `SHA256SUMS` pins them to the release tag, and a unit test checks it.

- `0.1.0/`: installed to `/usr/share/plasma-nm-vpn/{sb,xray,amneziawg}/`, as 0.1.0 had them. Dropped in 0.3.0.
