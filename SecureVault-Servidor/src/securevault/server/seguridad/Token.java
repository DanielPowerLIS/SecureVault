package securevault.server.seguridad;

/** Datos verificados que el servidor obtiene de un token de sesión. */
public final class Token {

    private final long usuarioId;
    private final String rolCodigo;
    private final long emitidoEnMs;
    private final long expiraEnMs;
    private final String jti;

    Token(
            long usuarioId,
            String rolCodigo,
            long emitidoEnMs,
            long expiraEnMs,
            String jti) {
        this.usuarioId = usuarioId;
        this.rolCodigo = rolCodigo;
        this.emitidoEnMs = emitidoEnMs;
        this.expiraEnMs = expiraEnMs;
        this.jti = jti;
    }

    public long getUsuarioId() {
        return usuarioId;
    }

    public String getRolCodigo() {
        return rolCodigo;
    }

    public long getEmitidoEnMs() {
        return emitidoEnMs;
    }

    public long getExpiraEnMs() {
        return expiraEnMs;
    }

    public String getJti() {
        return jti;
    }
}
