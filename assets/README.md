# Offline country map

The outlines in `countries.txt` derive from Natural Earth 1:110m Admin 0 Countries, a public domain dataset. The source is [ne_110m_admin_0_countries.geojson](https://github.com/nvkelso/natural-earth-vector/blob/master/geojson/ne_110m_admin_0_countries.geojson). Country codes serve as display keys. Boundaries are approximate.

To refresh, run `python3 tools/countries.py path/to/ne_110m_admin_0_countries.geojson` from the repository root. The build uses `tools/atlas.zig` to triangulate the millidegree rings, verify their area and write little-endian coordinates and triangle indices. The desktop never needs to fetch map tiles.

The embedded country icons use flag-icons 7.3.2 under the MIT license in flags-LICENSE. Rebuild the atlas with tools/flags.c linked to librsvg and Cairo, then pass the unpacked package and the compiled executable to tools/flags.py. The normal Zig build uses the checked-in PNG and index.
