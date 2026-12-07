package securevault.server.seguridad;

/** Identificador y vencimiento del desafío enviado al correo del usuario. */
public final class DesafioMfaCorreo {

    private final String desafioMfaId;
    private final long expiraEnMs;

    public DesafioMfaCorreo(String desafioMfaId, long expiraEnMs) {
        if (desafioMfaId == null || desafioMfaId.trim().isEmpty()) {
            throw new IllegalArgumentException(
                    "El identificador del desafío es obligatorio");
        }
        if (expiraEnMs <= 0) {
            throw new IllegalArgumentException(
                    "El vencimiento del desafío no es válido");
        }
        this.desafioMfaId = desafioMfaId;
        this.expiraEnMs = expiraEnMs;
    }

    public String getDesafioMfaId() {
        return desafioMfaId;
    }

    public long getExpiraEnMs() {
        return expiraEnMs;
    }
}
