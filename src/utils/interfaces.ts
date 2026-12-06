/** A TURN grant, as the relay issuer hands it out. */
export interface TurnCredentials {
  urls: string[];
  username: string;
  credential: string;
  /**
   * Absolute TURN REST expiry. It must equal the timestamp prefix authenticated
   * inside `username`; carrying it explicitly lets clients schedule refresh
   * without interpreting an undocumented deployment convention.
   */
  expiresAtUnixSeconds: number;
}
