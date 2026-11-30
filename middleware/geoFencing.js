// Geo-Fencing Middleware — IP Geolocation & Location Restriction
// Uses ip-api.com (free, no key required)
const http = require('http');

// Cache geo lookups to avoid repeated API calls
const geoCache = new Map();

function getGeoLocation(ip) {
    return new Promise((resolve) => {
        // Localhost / private IPs → simulate as local
        if (ip === '127.0.0.1' || ip === '::1' || ip === '::ffff:127.0.0.1' || ip.startsWith('192.168.') || ip.startsWith('10.')) {
            resolve({
                country: 'India',
                countryCode: 'IN',
                region: 'Telangana',
                city: 'Hyderabad',
                lat: 17.385,
                lon: 78.4867,
                isp: 'Local Network',
                query: ip,
            });
            return;
        }

        // Check cache
        if (geoCache.has(ip)) {
            resolve(geoCache.get(ip));
            return;
        }

        const url = `http://ip-api.com/json/${ip}?fields=status,country,countryCode,region,regionName,city,lat,lon,isp,query`;

        http.get(url, (res) => {
            let data = '';
            res.on('data', (chunk) => { data += chunk; });
            res.on('end', () => {
                try {
                    const geo = JSON.parse(data);
                    if (geo.status === 'success') {
                        geoCache.set(ip, geo);
                        resolve(geo);
                    } else {
                        resolve({ country: 'Unknown', countryCode: 'XX', city: 'Unknown', query: ip });
                    }
                } catch (e) {
                    resolve({ country: 'Unknown', countryCode: 'XX', city: 'Unknown', query: ip });
                }
            });
        }).on('error', () => {
            resolve({ country: 'Unknown', countryCode: 'XX', city: 'Unknown', query: ip });
        });
    });
}

function checkGeoRestriction(geo, restriction) {
    if (!restriction || restriction === 'anywhere') return { allowed: true };

    const restrictionMap = {
        'india': { check: () => geo.countryCode === 'IN', label: 'India Only' },
        'hyderabad': { check: () => geo.city?.toLowerCase() === 'hyderabad', label: 'Hyderabad Only' },
        'mumbai': { check: () => geo.city?.toLowerCase() === 'mumbai', label: 'Mumbai Only' },
        'delhi': { check: () => geo.city?.toLowerCase().includes('delhi'), label: 'Delhi Only' },
        'bangalore': { check: () => geo.city?.toLowerCase() === 'bangalore' || geo.city?.toLowerCase() === 'bengaluru', label: 'Bangalore Only' },
        'usa': { check: () => geo.countryCode === 'US', label: 'USA Only' },
        'uk': { check: () => geo.countryCode === 'GB', label: 'UK Only' },
    };

    const rule = restrictionMap[restriction.toLowerCase()];
    if (!rule) return { allowed: true };

    return {
        allowed: rule.check(),
        label: rule.label,
        detectedLocation: `${geo.city}, ${geo.country}`,
        detectedCountry: geo.countryCode,
    };
}

module.exports = { getGeoLocation, checkGeoRestriction };
