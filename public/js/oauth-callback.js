/* External callback script for GitHub OAuth popup flow (CSP script-src 'self'). */
(function () {
  'use strict';
  var el = document.getElementById('oauthCb');
  if (!el) return;
  var status = el.getAttribute('data-status') || 'error';
  var next = el.getAttribute('data-next') || '/#/dashboard';
  var error = el.getAttribute('data-error') || '';
  var reason = el.getAttribute('data-reason') || '';

  function safeHashTarget(raw) {
    if (!raw || raw === '/') return '/#/dashboard';
    if (raw.startsWith('/#')) return raw;
    if (raw.startsWith('/') && !raw.startsWith('//') && raw.indexOf('\\') === -1) {
      return '/#' + raw;
    }
    return '/#/dashboard';
  }

  var msg = status === 'ok'
    ? { type: 'OAUTH_AUTH_SUCCESS', next: next }
    : { type: 'OAUTH_AUTH_ERROR', error: error || 'oauth_token_exchange_failed', reason: reason };

  var fallbackUrl = status === 'ok'
    ? safeHashTarget(next)
    : '/#/login?' + new URLSearchParams(reason ? { error: msg.error, reason: reason } : { error: msg.error }).toString();

  var backLink = document.getElementById('oauthBack');
  if (backLink) backLink.setAttribute('href', fallbackUrl);

  try {
    if (window.opener && !window.opener.closed) {
      window.opener.postMessage(msg, window.location.origin);
      window.close();
      // If browser prevents window.close(), keep a clean link visible.
      return;
    }
  } catch (e) {
    // Fall back to direct navigation below.
  }

  window.location.replace(fallbackUrl);
})();
