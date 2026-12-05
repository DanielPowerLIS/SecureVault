package securevault.server.seguridad;

/** Token firmado y vencimiento exacto que el servidor devuelve al cliente. */
public final class TokenEmitido {

    private final String token;
    private final long expiraEnMs;

    public TokenEmitido(String token, long expiraEnMs) {
        this.token = token;
        this.expiraEnMs = expiraEnMs;
    }

    public String getToken() {
        return token;
    }

    public long getExpiraEnMs() {
        return expiraEnMs;
    }
}
