# Data files of earlier releases

A daemon of the previous release that is running during an upgrade keeps reading its core templates and list
files at their old paths (design.md, “Packages”, item “Removal and upgrades”). 0.1.0's files shipped here, pinned by
`SHA256SUMS`, through 0.3.0; they are gone from 0.4.0, which a 0.1.0 installation upgrades to only with its
connections down (decided 2026-12-04, milestone 10.1).

Nothing more is frozen here. A 0.2.0 daemon reads every data file once at `Connect` (`pnv_data_file`,
`pnv_data_load`), so its session keeps working when an upgrade replaces them. A 0.3.0 routing session reads its
series' `lists.conf` again when it reconnects, and AmneziaWG's when a newer list arrives; without it, it goes entirely
through the tunnel or keeps the list it applied (test_99).
