function getCurrentSeconds() {
  return Math.round(new Date().getTime() / 1000.0);
}

function stripSpaces(str) {
  return String(str || '').replace(/\s/g, '');
}

function truncateTo(str, digits) {
  if (!str) return '';
  const s = String(str);
  if (s.length <= digits) {
    return s;
  }

  return s.slice(-digits);
}

// Find parameter value matching candidate keys (case-insensitive & separator-insensitive)
function getParamValue(searchParams, targetKeys) {
  if (!searchParams) return null;
  // 1. Exact match check
  for (const key of targetKeys) {
    if (searchParams.has(key)) {
      return searchParams.get(key);
    }
  }
  // 2. Case-insensitive & normalized check (e.g., 'secret_key', 'secretKey', 'Secret Key' match 'secretkey')
  const normalizedTargets = targetKeys.map(function (k) {
    return k.toLowerCase().replace(/[-_ \s]/g, '');
  });
  for (const [key, value] of searchParams.entries()) {
    const normKey = key.toLowerCase().replace(/[-_ \s]/g, '');
    if (normalizedTargets.indexOf(normKey) !== -1) {
      return value;
    }
  }
  return null;
}

// Check if string contains an otpauth URI or plain secret
function parseSecretCandidate(value) {
  if (!value || typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (trimmed.startsWith('otpauth://')) {
    try {
      const parsed = OTPAuth.URI.parse(trimmed);
      return {
        secret: parsed.secret ? parsed.secret.base32 : null,
        digits: parsed.digits,
        period: parsed.period,
        algorithm: parsed.algorithm
      };
    } catch (e) {
      // ignore parse error
    }
  }
  return { secret: trimmed };
}

// Backward compatibility helper
function parseURLSearch(search) {
  const queryParams = (search || '').substr(1).split('&').reduce(function (q, query) {
    if (!query) return q;
    const chunks = query.split('=');
    const key = chunks[0];
    let value = decodeURIComponent(chunks[1] || '');
    value = isNaN(Number(value)) ? value : Number(value);
    return (q[key] = value, q);
  }, {});

  return queryParams;
}

const app = Vue.createApp({
  data() {
    return {
      secret_key: 'IQOJWUK4QWNINYAJA5QDB45ES725VLXQ',
      digits: 6,
      period: 30,
      algorithm: 'SHA1',
      updatingIn: 30,
      token: null,
      clipboardButton: null,
    };
  },

  mounted: function () {
    this.readUrlParameters();
    this.update();

    this.intervalHandle = setInterval(this.update, 1000);

    this.clipboardButton = new ClipboardJS('#clipboard-button');

    this.onUrlChange = () => {
      this.readUrlParameters();
      this.update();
    };
    window.addEventListener('hashchange', this.onUrlChange);
    window.addEventListener('popstate', this.onUrlChange);
  },

  beforeUnmount: function () {
    this.cleanup();
  },

  unmounted: function () {
    this.cleanup();
  },

  destroyed: function () {
    this.cleanup();
  },

  computed: {
    totp: function () {
      try {
        const cleanSecret = stripSpaces(this.secret_key);
        if (!cleanSecret) return null;
        return new OTPAuth.TOTP({
          algorithm: this.algorithm || 'SHA1',
          digits: Number(this.digits) || 6,
          period: Number(this.period) || 30,
          secret: OTPAuth.Secret.fromBase32(cleanSecret),
        });
      } catch (e) {
        return null;
      }
    }
  },

  watch: {
    secret_key: function (newVal) {
      if (typeof newVal === 'string' && newVal.trim().startsWith('otpauth://')) {
        const parsed = parseSecretCandidate(newVal);
        if (parsed && parsed.secret) {
          this.secret_key = parsed.secret;
          if (parsed.digits) this.digits = parsed.digits;
          if (parsed.period) this.period = parsed.period;
          if (parsed.algorithm) this.algorithm = parsed.algorithm;
        }
      }
      this.update();
    },
    digits: function () {
      this.update();
    },
    period: function () {
      this.update();
    },
    algorithm: function () {
      this.update();
    }
  },

  methods: {
    cleanup: function () {
      if (this.intervalHandle) {
        clearInterval(this.intervalHandle);
      }
      if (this.clipboardButton) {
        this.clipboardButton.destroy();
      }
      if (this.onUrlChange) {
        window.removeEventListener('hashchange', this.onUrlChange);
        window.removeEventListener('popstate', this.onUrlChange);
      }
    },

    update: function () {
      const period = Number(this.period) || 30;
      this.updatingIn = period - (getCurrentSeconds() % period);
      try {
        if (this.totp) {
          this.token = truncateTo(this.totp.generate(), Number(this.digits) || 6);
        } else {
          this.token = '------';
        }
      } catch (e) {
        this.token = '------';
      }
    },

    readUrlParameters: function () {
      const secretKeys = ['secret_key', 'secretKey', 'SecretKey', 'Secret Key', 'secret', 'key', 'otpauth', 'uri', 'url'];
      const digitKeys = ['digits', 'digit', 'num_digits'];
      const periodKeys = ['period', 'step', 'interval'];
      const algoKeys = ['algorithm', 'algo'];

      let searchParams = null;
      try {
        searchParams = new URLSearchParams(window.location.search);
      } catch (e) {}

      let hashParams = null;
      let rawHashSecret = null;
      const rawHash = (window.location.hash || '').replace(/^#[/?]*/, '');
      if (rawHash) {
        if (rawHash.includes('=')) {
          try {
            hashParams = new URLSearchParams(rawHash);
          } catch (e) {}
        } else {
          rawHashSecret = rawHash;
        }
      }

      // Priority: query parameter -> hash parameter -> direct hash string
      const rawSecret = (searchParams ? getParamValue(searchParams, secretKeys) : null)
        || (hashParams ? getParamValue(hashParams, secretKeys) : null)
        || rawHashSecret;

      if (rawSecret) {
        const parsed = parseSecretCandidate(rawSecret);
        if (parsed && parsed.secret) {
          this.secret_key = parsed.secret;
          if (parsed.digits) this.digits = parsed.digits;
          if (parsed.period) this.period = parsed.period;
          if (parsed.algorithm) this.algorithm = parsed.algorithm;
        } else {
          this.secret_key = rawSecret;
        }
      }

      // Digits
      const digitsVal = (searchParams ? getParamValue(searchParams, digitKeys) : null)
        || (hashParams ? getParamValue(hashParams, digitKeys) : null);
      if (digitsVal && !isNaN(Number(digitsVal))) {
        this.digits = Number(digitsVal);
      }

      // Period
      const periodVal = (searchParams ? getParamValue(searchParams, periodKeys) : null)
        || (hashParams ? getParamValue(hashParams, periodKeys) : null);
      if (periodVal && !isNaN(Number(periodVal))) {
        this.period = Number(periodVal);
      }

      // Algorithm
      const algoVal = (searchParams ? getParamValue(searchParams, algoKeys) : null)
        || (hashParams ? getParamValue(hashParams, algoKeys) : null);
      if (algoVal) {
        this.algorithm = algoVal.toUpperCase();
      }
    },

    // Backward compatibility methods
    getKeyFromUrl: function () {
      this.readUrlParameters();
    },

    getQueryParameters: function () {
      this.readUrlParameters();
    }
  }
});

app.mount('#app');
