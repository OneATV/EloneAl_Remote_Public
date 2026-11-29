/** UI formatting only; the native agent still validates every request. */
export function normalizeDeviceId(input: string): string {
  const value = input.trim();
  if (/^[1-9][0-9]{8}$/.test(value)) return value;
  if (/^[1-9][0-9]{2}([ -])[0-9]{3}\1[0-9]{3}$/.test(value)) {
    return value.replace(/[ -]/g, "");
  }
  return "";
}

export function formatDeviceId(input: string): string {
  const id = normalizeDeviceId(input);
  return id ? `${id.slice(0, 3)} ${id.slice(3, 6)} ${id.slice(6)}` : "";
}
