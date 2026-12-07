package securevault.comun.dominio;

/**
 *
 * @author adair
 */
public final class UsuarioId {

    private final long identificadorUsuario;

    public UsuarioId(long identificadorUsuario) {
        if (identificadorUsuario <= 0) {
            throw new IllegalArgumentException(
                    "El identificador del usuario debe ser mayor que cero.");
        }

        this.identificadorUsuario = identificadorUsuario;
    }

    public long getIdentificadorUsuario() {
        return identificadorUsuario;
    }

    @Override
    public String toString() {
        return Long.toString(identificadorUsuario);
    }
}
