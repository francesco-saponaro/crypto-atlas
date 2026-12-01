// The arguments for one target, as a LIST, never as one shell string.
// execFile passes each item to Nmap as it is, with no shell in between, so a host name can never smuggle in
// an extra command (command injection). This is a guardrail, not a style choice.
export function nmapArgs(host: string, port: number, outputFile: string): string[] {
  return [
    "-Pn", //                                   don't ping first: many servers block ping, and we already know the port
    "-sT", //                                   a normal TCP connection, so no administrator rights are needed
    "-sV", //                                   detect the server software and its version
    "--script",
    "ssl-enum-ciphers,vulners", //              every TLS version and cipher accepted; known CVEs for the version found
    "-p",
    String(port), //                            only the one port in scope, nothing else on the host
    "-oX",
    outputFile, //                              Nmap's XML report: the file our parser reads
    host,
  ];
}
