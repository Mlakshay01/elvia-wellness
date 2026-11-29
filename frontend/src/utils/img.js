/* Cloudinary delivery optimisation: serves WebP/AVIF (f_auto), smart quality (q_auto) and a
   width cap so phones never download a full-size PNG. Non-Cloudinary or already-transformed
   URLs are returned unchanged. */
export function opt(url, width = 800) {
  if (typeof url !== "string" || !url.includes("res.cloudinary.com") || !url.includes("/upload/")) return url;
  if (/\/upload\/[a-z]{1,3}_[^/]*\//.test(url)) return url; // already has a transformation
  return url.replace("/upload/", `/upload/f_auto,q_auto,w_${width}/`);
}
