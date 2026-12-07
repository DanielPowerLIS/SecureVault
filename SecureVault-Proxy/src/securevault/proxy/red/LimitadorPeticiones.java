package securevault.proxy.red;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 *
 * @author Gabriel Hernández Martínez
 */
final class LimitadorPeticiones {

    private static final long MILISEGUNDOS_POR_SEGUNDO = 1000L;

    private final int maximoPorSegundo;
    private final Map<String, Ventana> ventanas;

    /**
     * Guarda cuántas peticiones por segundo acepta de cada IP.
     */
    LimitadorPeticiones(int maximoPorSegundo) {
        this.maximoPorSegundo = maximoPorSegundo;
        this.ventanas = new ConcurrentHashMap<>();
    }

    /**
     * Cuenta la petición de la IP y dice si todavía está dentro del límite del segundo actual.
     */
    boolean permitir(String ip) {
        long segundoActual = System.currentTimeMillis() / MILISEGUNDOS_POR_SEGUNDO;
        Ventana ventana = ventanas.compute(ip, (clave, anterior) -> Ventana.contar(anterior, segundoActual));
        return ventana.getPeticiones() <= maximoPorSegundo;
    }

    private static final class Ventana {

        private final long segundo;
        private final int peticiones;

        private Ventana(long segundo, int peticiones) {
            this.segundo = segundo;
            this.peticiones = peticiones;
        }

        /**
         * Empieza en 1 si cambió el segundo; si no, suma una petición.
         */
        private static Ventana contar(Ventana anterior, long segundoActual) {
            boolean esSegundoNuevo = anterior == null || anterior.segundo != segundoActual;
            Ventana siguiente;
            if (esSegundoNuevo) {
                siguiente = new Ventana(segundoActual, 1);
            } else {
                siguiente = new Ventana(segundoActual, anterior.peticiones + 1);
            }
            return siguiente;
        }

        private int getPeticiones() {
            return peticiones;
        }
    }
}
