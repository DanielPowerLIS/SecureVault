package securevault.cliente.operador;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import securevault.comun.dominio.ResumenOrden;

/**
 *
 * @author adair
 */
public final class PaginaOrdenes {

    public static final int MAXIMO_ORDENES = 8;

    private final List<ResumenOrden> ordenes;
    private final long folioPosterior;
    private final int limiteSolicitado;

    public PaginaOrdenes(List<ResumenOrden> ordenes,
            long folioPosterior, int limiteSolicitado) {
        Objects.requireNonNull(ordenes, "La lista de órdenes es obligatoria.");
        if (folioPosterior < 0 || limiteSolicitado < 1
                || limiteSolicitado > MAXIMO_ORDENES
                || ordenes.size() > limiteSolicitado) {
            throw new IllegalArgumentException("Los datos de paginación no son válidos.");
        }
        List<ResumenOrden> copiaOrdenes = new ArrayList<>(ordenes);
        long ultimoFolio = folioPosterior;
        for (ResumenOrden orden : copiaOrdenes) {
            Objects.requireNonNull(orden, "La página no admite órdenes nulas.");
            long folioActual = orden.getFolio().getNumeroFolio();
            if (folioActual <= ultimoFolio) {
                throw new IllegalArgumentException(
                        "Las órdenes deben tener folios crecientes y posteriores al cursor.");
            }
            ultimoFolio = folioActual;
        }
        this.ordenes = Collections.unmodifiableList(copiaOrdenes);
        this.folioPosterior = folioPosterior;
        this.limiteSolicitado = limiteSolicitado;
    }

    public List<ResumenOrden> getOrdenes() {
        return ordenes;
    }

    public long getFolioPosterior() {
        return folioPosterior;
    }

    public long getSiguienteFolio() {
        return ordenes.isEmpty() ? folioPosterior
                : ordenes.get(ordenes.size() - 1).getFolio().getNumeroFolio();
    }

    public boolean puedeHaberMas() {
        return ordenes.size() == limiteSolicitado;
    }
}
