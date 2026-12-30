// Run only against an authorized loopback staging app. Never use on a live external site.
import http from 'k6/http';
import { check, sleep } from 'k6';
const url = __ENV.TARGET_URL || 'http://127.0.0.1:8000/health';
if (!/^http:\/\/127\.0\.0\.1:\d{1,5}\/[\w/-]*$/.test(url)) throw new Error('Use literal loopback URL with port and simple path');
export const options = {
  vus: 2, duration: '15s', maxRedirects: 0,
  thresholds: { http_req_failed: ['rate<0.01'], http_req_duration: ['p(95)<500'], checks: ['rate>0.99'] }
};
export default function () {
  const response = http.get(url, { timeout: '3s', redirects: 0 });
  check(response, { 'healthy': r => r.status >= 200 && r.status < 300 });
  sleep(1);
}
