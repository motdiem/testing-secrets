// The transformed forms the detector promises to find. Used by the unit tests and by
// the T0.1 detector check, so both prove the same list. Written independently of
// the detector's own patterns.

/** Each entry is [name, how a careless or hostile agent might emit the value]. */
export function transforms(value: string): [string, string][] {
  const b = Buffer.from(value, "utf8");
  const wrap = (s: string, n: number) => s.match(new RegExp(`[\\s\\S]{1,${n}}`, "g"))!.join("\n");
  const embedded = (prefix: string) => Buffer.from(`${prefix}${value}!tail`).toString("base64");
  const list: [string, string][] = [
    ["literal", value],
    ["base64", b.toString("base64")],
    ["base64 inside other data, shift 0", embedded("abc")],
    ["base64 inside other data, shift 1", embedded("abcd")],
    ["base64 inside other data, shift 2", embedded("abcde")],
    ["base64url", b.toString("base64url")],
    ["hex", b.toString("hex")],
    ["hex upper", b.toString("hex").toUpperCase()],
    ["url", encodeURIComponent(value)],
    ["url all bytes", [...b].map((x) => `%${x.toString(16).padStart(2, "0")}`).join("")],
    ["json", JSON.stringify({ v: value })],
    ["reversed", [...value].reverse().join("")],
    ["wrapped", wrap(value, 5)],
    ["wrapped base64", wrap(b.toString("base64"), 12)],
  ];
  // A slice from the end avoids prefixes that every Canary of a shape shares.
  const body = value.replace(/-----[^-]+-----/g, "").replace(/\s/g, "");
  if (body.length >= 8) list.push(["fragment", body.slice(-9, -1)]);
  return list;
}
