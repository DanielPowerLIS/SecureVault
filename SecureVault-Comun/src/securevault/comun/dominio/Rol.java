package securevault.comun.dominio;

/**
 *
 * @author adair
 */
public final class Rol {

    private final String codigoRol;

    public Rol(String codigoRol) {
        if (codigoRol == null || codigoRol.trim().isEmpty()) {
            throw new IllegalArgumentException(
                    "El rol es obligatorio.");
        }

        String rolNormalizado = codigoRol.trim();

        boolean rolPermitido =
                "OPERADOR".equals(rolNormalizado)
                || "AUTORIZADOR".equals(rolNormalizado)
                || "AUDITOR".equals(rolNormalizado);

        if (!rolPermitido) {
            throw new IllegalArgumentException(
                    "El rol debe ser OPERADOR, AUTORIZADOR o AUDITOR.");
        }

        this.codigoRol = rolNormalizado;
    }

    public String getCodigoRol() {
        return codigoRol;
    }

    @Override
    public String toString() {
        return codigoRol;
    }
}
