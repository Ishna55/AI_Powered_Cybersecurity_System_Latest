"""Backend threat-intelligence reputation checks and SQLite response cache."""

from __future__ import annotations

import base64
import ipaddress
import json
import os
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone

from src.database import (
    get_threat_intelligence_cache,
    get_threat_intelligence_status,
    save_threat_intelligence_check,
)
from src.url_detector import normalize_http_url
from src.url_detector import safe_url_preview


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class ThreatIntelligenceService:
    def __init__(self, database_path, provider_overrides=None):
        self.database_path = database_path
        self.timeout = max(1, int(os.getenv('THREAT_INTEL_TIMEOUT_SECONDS', '5')))
        self.cache_ttl = max(1, int(os.getenv('THREAT_INTEL_CACHE_TTL_SECONDS', '900')))
        self.overrides = provider_overrides or {}

    def _key(self, name):
        if name in self.overrides:
            return str(self.overrides[name] or '').strip()
        env_name = {
            'google': 'GOOGLE_SAFE_BROWSING_API_KEY',
            'virustotal': 'VIRUSTOTAL_API_KEY',
            'abuseipdb': 'ABUSEIPDB_API_KEY',
        }[name]
        return os.getenv(env_name, '').strip()

    def provider_status(self):
        return {
            'google_safe_browsing': {
                'configured': bool(self._key('google')),
                'available': bool(self._key('google')),
            },
            'virustotal': {
                'configured': bool(self._key('virustotal')),
                'available': bool(self._key('virustotal')),
            },
            'urlhaus': {
                'configured': True,
                'available': True,
            },
            'abuseipdb': {
                'configured': bool(self._key('abuseipdb')),
                'available': bool(self._key('abuseipdb')),
            },
        }

    def _request_json(self, url, data=None, headers=None, method=None):
        opener = urllib.request.build_opener(_NoRedirect())
        body = None
        if data is not None:
            body = json.dumps(data).encode('utf-8')
        request = urllib.request.Request(
            url,
            data=body,
            headers=headers or {},
            method=method,
        )
        with opener.open(request, timeout=self.timeout) as response:
            if response.status < 200 or response.status >= 300:
                raise urllib.error.HTTPError(
                    url, response.status, 'Unexpected provider response',
                    response.headers, None,
                )
            payload = response.read(2_000_000)
            return json.loads(payload.decode('utf-8'))

    @staticmethod
    def normalize_domain(value):
        if not isinstance(value, str):
            raise ValueError("Provide the domain as a string.")
        domain = value.strip().lower().rstrip('.')
        if len(domain) > 253 or not domain:
            raise ValueError("The domain is invalid.")
        if '://' in domain or '/' in domain or '?' in domain or '#' in domain:
            raise ValueError("Provide a bare hostname, not a URL.")
        try:
            ipaddress.ip_address(domain)
        except ValueError:
            pass
        else:
            raise ValueError("Use the IP reputation endpoint for IP addresses.")
        try:
            normalized = domain.encode('idna').decode('ascii')
        except UnicodeError as error:
            raise ValueError("The domain is not a valid internationalized domain.") from error
        labels = normalized.split('.')
        if (len(labels) < 2 or
                any(not label or len(label) > 63 or
                    not all(char.isalnum() or char == '-' for char in label) or
                    label.startswith('-') or label.endswith('-')
                    for label in labels)):
            raise ValueError("The domain is malformed.")
        if normalized.endswith(('.localhost', '.local', '.internal', '.home', '.lan', '.invalid')):
            raise ValueError("Private or reserved domains are not supported.")
        return normalized

    @staticmethod
    def normalize_ip(value):
        if not isinstance(value, str):
            raise ValueError("Provide the IP address as a string.")
        try:
            address = ipaddress.ip_address(value.strip())
        except ValueError as error:
            raise ValueError("The IP address is invalid.") from error
        if not address.is_global:
            raise ValueError("Private, loopback, link-local, and reserved IP addresses are not supported.")
        return str(address)

    def validate_resolvable_domain(self, domain):
        normalized = self.normalize_domain(domain)
        try:
            answers = socket.getaddrinfo(normalized, None)
        except socket.gaierror as error:
            raise ValueError("The domain could not be resolved.") from error
        for answer in answers:
            address = answer[4][0]
            try:
                parsed = ipaddress.ip_address(address)
            except ValueError:
                continue
            if not parsed.is_global:
                raise ValueError("The domain resolves to a private or restricted network.")
        if not answers:
            raise ValueError("The domain could not be resolved.")
        return normalized

    def normalize_url(self, value):
        normalized, domain = normalize_http_url(value)
        try:
            ipaddress.ip_address(domain)
        except ValueError:
            domain = self.normalize_domain(domain)
            try:
                answers = socket.getaddrinfo(domain, None)
            except socket.gaierror:
                return normalized, domain
            for answer in answers:
                address = answer[4][0]
                try:
                    parsed = ipaddress.ip_address(address)
                except ValueError:
                    continue
                if not parsed.is_global:
                    raise ValueError("The domain resolves to a private or restricted network.")
        else:
            self.normalize_ip(domain)
        return normalized, domain

    def _cached(self, indicator_type, indicator, provider):
        return get_threat_intelligence_cache(
            self.database_path, indicator_type, indicator, provider
        )

    def _save(self, event_id, indicator_type, indicator, provider,
              verdict, confidence, status, details):
        save_threat_intelligence_check(
            self.database_path, event_id, indicator_type, indicator, provider,
            verdict, confidence, status, details, self.cache_ttl,
        )

    def _urlhaus(self, indicator_type, indicator):
        if indicator_type == 'url':
            endpoint = 'https://urlhaus-api.abuse.ch/v1/url/'
            payload = {'url': indicator}
        else:
            endpoint = 'https://urlhaus-api.abuse.ch/v1/host/'
            payload = {'host': indicator}
        data = urllib.parse.urlencode(payload).encode('utf-8')
        request = urllib.request.Request(
            endpoint,
            data=data,
            headers={'User-Agent': 'SentinelAI/1.0'},
            method='POST',
        )
        opener = urllib.request.build_opener(_NoRedirect())
        with opener.open(request, timeout=self.timeout) as response:
            payload = json.loads(response.read(2_000_000).decode('utf-8'))
        status = str(payload.get('query_status', 'unknown')).lower()
        if status in ('ok', 'found'):
            return {
                'verdict': 'malicious',
                'confidence': 95.0,
                'status': 'available',
                'details': {
                    'known_malware_host': bool(payload.get('urlhaus_reference') or payload.get('urls')),
                    'query_status': status,
                },
            }
        if status in ('no_results', 'not_found'):
            return {
                'verdict': 'clean',
                'confidence': 60.0,
                'status': 'available',
                'details': {'query_status': status, 'no_match': True},
            }
        return {
            'verdict': 'unknown',
            'confidence': None,
            'status': 'unavailable',
            'details': {'query_status': status},
        }

    def _google_safe_browsing(self, indicator):
        key = self._key('google')
        if not key:
            return None
        endpoint = (
            'https://safebrowsing.googleapis.com/v4/threatMatches:find'
            f'?key={urllib.parse.quote(key, safe="")}'
        )
        body = {
            'client': {'clientId': 'sentinel-ai', 'clientVersion': '1.0'},
            'threatInfo': {
                'threatTypes': [
                    'MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE',
                    'POTENTIALLY_HARMFUL_APPLICATION',
                ],
                'platformTypes': ['ANY_PLATFORM'],
                'threatEntryTypes': ['URL'],
                'threatEntries': [{'url': indicator}],
            },
        }
        payload = self._request_json(
            endpoint, body, {'Content-Type': 'application/json'}
        )
        matches = payload.get('matches') or []
        if matches:
            return {
                'verdict': 'malicious',
                'confidence': 95.0,
                'status': 'available',
                'details': {
                    'threat_types': sorted({
                        match.get('threatType', 'UNKNOWN') for match in matches
                    }),
                },
            }
        return {
            'verdict': 'clean',
            'confidence': 80.0,
            'status': 'available',
            'details': {'threat_matches': 0},
        }

    def _virustotal(self, indicator_type, indicator):
        key = self._key('virustotal')
        if not key:
            return None
        if indicator_type == 'url':
            encoded = base64.urlsafe_b64encode(indicator.encode('utf-8')).decode('ascii').rstrip('=')
            endpoint = f'https://www.virustotal.com/api/v3/urls/{encoded}'
        elif indicator_type == 'domain':
            endpoint = f'https://www.virustotal.com/api/v3/domains/{urllib.parse.quote(indicator, safe="")}'
        else:
            endpoint = f'https://www.virustotal.com/api/v3/ip_addresses/{indicator}'
        payload = self._request_json(
            endpoint, headers={'x-apikey': key, 'Accept': 'application/json'}
        )
        attributes = ((payload.get('data') or {}).get('attributes') or {})
        stats = attributes.get('last_analysis_stats') or {}
        malicious = int(stats.get('malicious', 0) or 0)
        suspicious = int(stats.get('suspicious', 0) or 0)
        harmless = int(stats.get('harmless', 0) or 0)
        total = malicious + suspicious + harmless
        if malicious or suspicious:
            ratio = (malicious + suspicious) / max(1, total)
            return {
                'verdict': 'malicious' if malicious else 'suspicious',
                'confidence': round(50 + ratio * 45, 2),
                'status': 'available',
                'details': {'last_analysis_stats': stats},
            }
        if total:
            return {
                'verdict': 'clean',
                'confidence': round(min(90.0, 50 + (harmless / total) * 40), 2),
                'status': 'available',
                'details': {'last_analysis_stats': stats},
            }
        return {
            'verdict': 'unknown',
            'confidence': None,
            'status': 'unavailable',
            'details': {'last_analysis_stats': stats},
        }

    def _abuseipdb(self, ip):
        key = self._key('abuseipdb')
        if not key:
            return None
        endpoint = (
            'https://api.abuseipdb.com/api/v2/check'
            f'?ipAddress={urllib.parse.quote(ip, safe="")}&maxAgeInDays=90&verbose'
        )
        payload = self._request_json(
            endpoint,
            headers={'Key': key, 'Accept': 'application/json'},
        )
        data = (payload.get('data') or {})
        score = data.get('abuseConfidenceScore')
        score_value = int(score) if isinstance(score, (int, float)) and not isinstance(score, bool) else None
        if score_value is not None and score_value >= 60:
            verdict = 'malicious'
        elif score_value is not None and score_value >= 20:
            verdict = 'suspicious'
        elif score_value is not None:
            verdict = 'clean'
        else:
            verdict = 'unknown'
        return {
            'verdict': verdict,
            'confidence': float(score_value) if score_value is not None else None,
            'status': 'available' if verdict != 'unknown' else 'unavailable',
            'details': {
                'abuse_confidence_score': score_value,
                'total_reports': data.get('totalReports'),
                'usage_type': data.get('usageType'),
            },
        }

    def check(self, indicator_type, indicator, event_id=None):
        if indicator_type == 'url':
            indicator, normalized_domain = self.normalize_url(indicator)
        elif indicator_type == 'domain':
            indicator = self.validate_resolvable_domain(indicator)
            normalized_domain = indicator
        elif indicator_type == 'ip':
            indicator = self.normalize_ip(indicator)
            normalized_domain = indicator
        else:
            raise ValueError("indicator_type must be url, domain, or ip.")

        cache_indicator = (
            safe_url_preview(indicator) if indicator_type == 'url'
            else indicator
        )

        provider_checks = []
        providers = []
        if indicator_type in ('url', 'domain'):
            providers.append(('URLhaus', lambda: self._urlhaus(indicator_type, indicator if indicator_type == 'url' else indicator)))
        if indicator_type in ('url', 'domain', 'ip'):
            providers.append(('VirusTotal', lambda: self._virustotal(indicator_type, indicator)))
        if indicator_type == 'ip':
            providers.append(('AbuseIPDB', lambda: self._abuseipdb(indicator)))

        for provider, call in providers:
            cached = self._cached(indicator_type, cache_indicator, provider)
            if cached is not None:
                provider_checks.append(cached)
                continue
            try:
                check = call()
            except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError,
                    socket.timeout, json.JSONDecodeError, OSError) as error:
                check = {
                    'provider': provider,
                    'verdict': 'unknown',
                    'confidence': None,
                    'status': 'unavailable',
                    'details': {
                        'error': type(error).__name__,
                    },
                }
            if check is None:
                check = {
                    'provider': provider,
                    'verdict': 'unknown',
                    'confidence': None,
                    'status': 'unconfigured',
                    'details': {'reason': 'Provider API key is not configured.'},
                }
            else:
                check['provider'] = provider
                if 'cached' in check:
                    check.pop('cached')
            self._save(
                event_id, indicator_type, cache_indicator, provider,
                check['verdict'], check['confidence'], check['status'],
                check['details'],
            )
            provider_checks.append(check)

        verdicts = [item['verdict'] for item in provider_checks]
        malicious = [item for item in provider_checks if item['verdict'] in ('malicious', 'high_risk')]
        suspicious = [item for item in provider_checks if item['verdict'] == 'suspicious']
        clean = [item for item in provider_checks if item['verdict'] == 'clean']
        unavailable = [item for item in provider_checks if item['status'] in ('error', 'unconfigured', 'unavailable')]

        conflicting = bool(malicious and clean)
        if conflicting:
            aggregate = 'suspicious'
            risk_score = 60
            confidence = max(
                [float(item['confidence'] or 0) for item in malicious + clean] or [50.0]
            )
        elif malicious:
            aggregate = 'malicious'
            risk_score = 90
            confidence = max(float(item['confidence'] or 0) for item in malicious)
        elif suspicious:
            aggregate = 'suspicious'
            risk_score = 60
            confidence = max([float(item['confidence'] or 0) for item in suspicious] or [50.0])
        elif clean and not unavailable:
            aggregate = 'clean'
            risk_score = 20
            confidence = sum(float(item['confidence'] or 0) for item in clean) / len(clean)
        else:
            aggregate = 'unknown'
            risk_score = None
            confidence = None

        explanations = []
        if malicious:
            explanations.append(
                f"{malicious[0]['provider']} reported a malicious or known threat reputation."
            )
        if suspicious:
            explanations.append(
                f"{suspicious[0]['provider']} reported suspicious reputation indicators."
            )
        if clean:
            explanations.append(
                f"{len(clean)} provider(s) reported no matching reputation finding."
            )
        if unavailable:
            explanations.append(
                f"{len(unavailable)} reputation check(s) were unavailable or not configured."
            )
        if conflicting:
            explanations.insert(0, "Providers returned conflicting results.")
        if not explanations:
            explanations.append("No reputation verdict was available.")

        now = datetime.now(timezone.utc).isoformat()
        return {
            'indicator_type': indicator_type,
            'indicator': (
                safe_url_preview(indicator) if indicator_type == 'url'
                else normalized_domain
            ),
            'normalized_domain': normalized_domain if indicator_type != 'ip' else indicator,
            'verdict': aggregate,
            'risk_score': risk_score,
            'confidence': confidence,
            'last_checked': now,
            'providers': [
                {
                    'provider': item['provider'],
                    'verdict': item['verdict'],
                    'confidence': item['confidence'],
                    'status': item['status'],
                    'details': item['details'],
                    'cached': bool(item.get('cached')),
                }
                for item in provider_checks
            ],
            'conflicting': conflicting,
            'explanation': ' '.join(explanations),
        }

    def recent(self, limit=50):
        return get_threat_intelligence_status(self.database_path, limit)
