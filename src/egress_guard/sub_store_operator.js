function operator(proxies) {
  const BLOCKED_KEYS = new Set(/* __BLOCKED_KEYS__ */);
  const AI_TAG_REGEX = /AI专用/i;

  function getWsHost(proxy) {
    const wsOpts = proxy['ws-opts'] || proxy.wsOpts || {};
    const headers = wsOpts.headers || proxy['ws-headers'] || {};
    return String(headers.Host || headers.host || '').trim();
  }

  function getNodeKey(proxy) {
    const server = String(proxy.server || '').trim();
    const port = String(proxy.port || '').trim();
    const baseKey = `${server}:${port}`;
    const wsHost = getWsHost(proxy);
    return wsHost ? `${baseKey}|${wsHost}` : baseKey;
  }

  return proxies.map((proxy) => {
    const name = String(proxy.name || '');
    if (!AI_TAG_REGEX.test(name)) {
      return proxy;
    }
    const server = String(proxy.server || '').trim();
    const port = String(proxy.port || '').trim();
    const baseKey = `${server}:${port}`;
    const fullKey = getNodeKey(proxy);
    if (BLOCKED_KEYS.has(fullKey) || BLOCKED_KEYS.has(baseKey)) {
      return {
        ...proxy,
        name: name.replace(AI_TAG_REGEX, 'AI风控排除'),
      };
    }
    return proxy;
  });
}
