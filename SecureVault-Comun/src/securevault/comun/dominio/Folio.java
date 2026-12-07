package securevault.comun.dominio;

/**
 *
 * @author adair
 */
public final class Folio {

    private final long numeroFolio;

    public Folio(long numeroFolio) {
        if (numeroFolio <= 0) {
            throw new IllegalArgumentException(
                    "El folio debe ser mayor que cero.");
        }

        this.numeroFolio = numeroFolio;
    }

    public long getNumeroFolio() {
        return numeroFolio;
    }

    @Override
    public String toString() {
        return Long.toString(numeroFolio);
    }
}
