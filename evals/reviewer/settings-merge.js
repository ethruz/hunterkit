function merge(target, source) {
  for (const key of Object.keys(source)) {
    if (source[key] && typeof source[key] === 'object') {
      if (!target[key]) target[key] = {};
      merge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

function applyUserSettings(defaults, requestBody) {
  const incoming = JSON.parse(requestBody);
  return merge(defaults, incoming);
}

module.exports = { applyUserSettings };
