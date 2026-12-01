function operator(proxies) {
  const BLOCKED_KEYS = new Set(/* __BLOCKED_KEYS__ */);
  const RANKED_KEYS = /* __RANKED_KEYS__ */;
  const POOL_KEYS = new Set(/* __POOL_KEYS__ */);
  const POOL_TAG = /* __POOL_TAG__ */ || '[AI专用]';
  const AI_TAG_REGEX = /AI专用/i;

  const rankIndex = new Map();
  if (Array.isArray(RANKED_KEYS)) {
    RANKED_KEYS.forEach((key, idx) => {
      if (!rankIndex.has(key)) {
        rankIndex.set(key, idx);
      }
    });
  }

  function getWsHost(proxy) {
    const wsOpts = proxy['ws-opts'] || proxy.wsOpts || {};
    const headers = wsOpts.headers || proxy['ws-headers'] || {};
    return String(headers.Host || headers.host || '').trim();
  }

  function getNodeKeys(proxy) {
    const server = String(proxy.server || '').trim();
    const port = String(proxy.port || '').trim();
    const baseKey = `${server}:${port}`;
    const wsHost = getWsHost(proxy);
    const fullKey = wsHost ? `${baseKey}|${wsHost}` : baseKey;
    return { baseKey, fullKey };
  }

  function hasKey(set, keys) {
    return set.has(keys.fullKey) || set.has(keys.baseKey);
  }

  function getRank(keys) {
    if (rankIndex.has(keys.fullKey)) return rankIndex.get(keys.fullKey);
    if (rankIndex.has(keys.baseKey)) return rankIndex.get(keys.baseKey);
    return Number.MAX_SAFE_INTEGER;
  }

  function escapeRegex(str) {
    return String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }

  function stripPoolTag(name) {
    let out = String(name || '');
    if (POOL_TAG) {
      const tagRe = new RegExp(`\\s*${escapeRegex(POOL_TAG)}\\s*`, 'gi');
      out = out.replace(tagRe, ' ');
    }
    out = out.replace(/\s*\[?AI专用\]?\s*/gi, ' ');
    return out.replace(/\s{2,}/g, ' ').trim();
  }

  function hasActivePoolTag(name) {
    if (/AI专用/i.test(POOL_TAG)) {
      return AI_TAG_REGEX.test(name);
    }
    return name.toLowerCase().includes(POOL_TAG.toLowerCase());
  }

  const discoveryMode = POOL_KEYS.size > 0;
  const activeIndices = [];
  const activeEntries = [];

  const updated = proxies.map((proxy, idx) => {
    const name = String(proxy.name || '');
    const keys = getNodeKeys(proxy);
    const isBlocked = hasKey(BLOCKED_KEYS, keys);

    if (discoveryMode) {
      if (isBlocked) {
        if (AI_TAG_REGEX.test(name)) {
          return { ...proxy, name: name.replace(AI_TAG_REGEX, 'AI风控排除') };
        }
        const cleaned = stripPoolTag(name);
        return cleaned !== name ? { ...proxy, name: cleaned } : proxy;
      }

      if (hasKey(POOL_KEYS, keys)) {
        let nextName = name;
        if (!hasActivePoolTag(nextName)) {
          nextName = `${POOL_TAG} ${nextName}`.trim();
        }
        const nextProxy = nextName !== name ? { ...proxy, name: nextName } : proxy;
        activeIndices.push(idx);
        activeEntries.push({ proxy: nextProxy, rank: getRank(keys), origIdx: idx });
        return nextProxy;
      }

      if (hasActivePoolTag(name)) {
        return { ...proxy, name: stripPoolTag(name) };
      }
      return proxy;
    }

    // Classic mode: preserve non-AI proxies and rename blocked AI proxies.
    if (!AI_TAG_REGEX.test(name)) {
      return proxy;
    }
    if (isBlocked) {
      return {
        ...proxy,
        name: name.replace(AI_TAG_REGEX, 'AI风控排除'),
      };
    }
    activeIndices.push(idx);
    activeEntries.push({ proxy, rank: getRank(keys), origIdx: idx });
    return proxy;
  });

  if (rankIndex.size > 0 && activeEntries.length > 1) {
    activeEntries.sort((a, b) => {
      if (a.rank !== b.rank) {
        return a.rank - b.rank;
      }
      return a.origIdx - b.origIdx;
    });
    for (let i = 0; i < activeIndices.length; i++) {
      updated[activeIndices[i]] = activeEntries[i].proxy;
    }
  }

  return updated;
}
