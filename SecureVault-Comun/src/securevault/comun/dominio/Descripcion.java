package securevault.comun.dominio;

/**
 *
 * @author adair
 */
public final class Descripcion {

    private final String detalleOperacion;

    public Descripcion(String detalleOperacion) {
        if (detalleOperacion == null
                || detalleOperacion.trim().isEmpty()) {
            throw new IllegalArgumentException(
                    "La descripción es obligatoria.");
        }

        String descripcionNormalizada = detalleOperacion.trim();

        int cantidadCaracteres = descripcionNormalizada.codePointCount(
                0, descripcionNormalizada.length());

        if (cantidadCaracteres > 1000) {
            throw new IllegalArgumentException(
                    "La descripción no puede superar 1000 caracteres.");
        }

        this.detalleOperacion = descripcionNormalizada;
    }

    public String getDetalleOperacion() {
        return detalleOperacion;
    }

    @Override
    public String toString() {
        return detalleOperacion;
    }
}
