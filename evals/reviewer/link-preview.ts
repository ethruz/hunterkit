const ALLOWED_HOSTS = new Set(['example.com', 'www.example.com', 'blog.example.com']);

export async function fetchPreview(rawUrl: string) {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new Error('invalid url');
  }
  if (url.protocol !== 'https:') throw new Error('https only');
  if (!ALLOWED_HOSTS.has(url.hostname)) throw new Error('host not allowed');
  const res = await fetch(url, { redirect: 'error' });
  return (await res.text()).slice(0, 2000);
}
