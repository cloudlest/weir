"""Reduce Natural Earth's ne_110m_admin_0_countries.geojson to millidegree outlines."""
import json
from pathlib import Path
import sys


codes = {'Taiwan': 'TW', 'Norway': 'NO', 'France': 'FR', 'Kosovo': 'XK', 'N. Cyprus': 'CY', 'Somaliland': 'SO'}
features = json.loads(Path(sys.argv[1]).read_bytes())['features']
with Path('assets/countries.txt').open('w') as stream:
    for feature in features:
        props = feature['properties']
        name = props['NAME']
        code = codes.get(name, props['ISO_A2'])
        geometry = feature['geometry']
        polygons = geometry['coordinates']
        if geometry['type'] == 'Polygon':
            polygons = [polygons]
        for rings in polygons:
            for i, ring in enumerate(rings):
                points = []
                for lon, lat in ring:
                    xy = f'{round(lon * 1000)},{round(lat * 1000)}'
                    if not points or xy != points[-1]:
                        points.append(xy)
                if points[-1] == points[0]:
                    points.pop()
                if len(points) >= 3:
                    print(code if not i else '--', name, ' '.join(points), sep='|', file=stream)
