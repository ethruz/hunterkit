export async function importAvatar(avatarUrl: string): Promise<ArrayBuffer> {
  if (!avatarUrl.includes('cdn.example.com')) {
    throw new Error('avatars must come from our CDN');
  }
  const res = await fetch(avatarUrl);
  if (!res.ok) throw new Error(`fetch failed: ${res.status}`);
  return res.arrayBuffer();
}
