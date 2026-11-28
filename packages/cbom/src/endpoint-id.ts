export const endpointId = (host: string, port: number): string => {
  const cleanHost = host.toLowerCase().trim().replace(/\.$/, ""); // Remove trailing dot

  if (!cleanHost) {
    throw new Error("Host must not be empty");
  }

  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error("Port must be a whole number between 1 and 65535");
  }

  return `${cleanHost}:${port}`;
};
