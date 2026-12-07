package securevault.comun.dominio;

/**
 *
 * @author adair
 */
public final class Beneficiario {

    private final String nombreBeneficiario;

    public Beneficiario(String nombreBeneficiario) {
        if (nombreBeneficiario == null
                || nombreBeneficiario.trim().isEmpty()) {
            throw new IllegalArgumentException(
                    "El beneficiario es obligatorio.");
        }

        String beneficiarioNormalizado = nombreBeneficiario.trim();

        int cantidadCaracteres = beneficiarioNormalizado.codePointCount(
                0, beneficiarioNormalizado.length());

        if (cantidadCaracteres > 160) {
            throw new IllegalArgumentException(
                    "El beneficiario no puede superar 160 caracteres.");
        }

        this.nombreBeneficiario = beneficiarioNormalizado;
    }

    public String getNombreBeneficiario() {
        return nombreBeneficiario;
    }

    @Override
    public String toString() {
        return nombreBeneficiario;
    }
}
