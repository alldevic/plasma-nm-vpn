# Data files of earlier releases

A daemon of the previous release that is running during an upgrade keeps reading its core templates and list
files at their old paths (design.md, “Packages”, item “Removal and upgrades”). The packages ship them here
unchanged for one more release; `SHA256SUMS` pins them to the release tag, and a unit test checks it.

- `0.1.0/`: installed to `/usr/share/plasma-nm-vpn/{sb,xray,amneziawg}/`, as 0.1.0 had them. Kept in 0.3.0, which
  is supported as an upgrade from 0.1.0 as well as from 0.2.0 (decided 2026-12-02, milestone 9.2); dropped in 0.4.0.

From 0.2.0 on, nothing more is frozen here: a 0.2.0 daemon reads every data file once at `Connect`
(`pnv_data_file`, `pnv_data_load`), so its session keeps working when an upgrade replaces them.
