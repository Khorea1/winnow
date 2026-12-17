import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';

/** @param {unknown} value */
function validPort(value) {
  return typeof value === 'number' && Number.isInteger(value) && value >= 1 && value <= 65535;
}

const envPort = process.env.WINNOW_PORT?.trim();
let port = envPort !== undefined && /^\d+$/.test(envPort) && validPort(Number(envPort)) ? Number(envPort) : undefined;
if (port === undefined) {
  const configPath = process.env.WINNOW_CONFIG?.trim() || path.join(process.env.WINNOW_DATA_DIR?.trim() || '.', 'config.json');
  try {
    const config = JSON.parse(fs.readFileSync(configPath, 'utf8'));
    if (validPort(config.port)) port = config.port;
  } catch {
    // Missing or invalid configuration uses the default port.
  }
}

const token = process.env.WINNOW_TOKEN || process.env.DASHBOARD_TOKEN || process.env.API_TOKEN;
const timer = setTimeout(() => process.exit(1), 4000);
timer.unref();
http
  .get({ hostname: 'localhost', port: port ?? 8080, path: '/__stats', headers: token ? { Authorization: `Bearer ${token}` } : {} }, (res) => {
    let body = '';
    res.setEncoding('utf8');
    res.on('data', (chunk) => {
      body += chunk;
    });
    res.on('end', () => process.exit(res.statusCode === 200 && body.includes('total') ? 0 : 1));
    res.on('error', () => process.exit(1));
  })
  .on('error', () => process.exit(1));
