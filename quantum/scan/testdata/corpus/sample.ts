// Labelled corpus TypeScript fixture exercising Node crypto, TLS options, and JWT signing.
import crypto from "crypto";
import tls from "tls";

crypto.createHash("sha1");
crypto.generateKeyPair("ed25519", {}, () => {});
tls.createServer({
  minVersion: "TLSv1.2",
  ecdhCurve: "X25519MLKEM768:X25519",
});
export const jwtAlgorithm = "RS256";
