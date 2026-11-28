package securevault.server.red.enmemoria;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import securevault.comun.protocolo.Mensaje;
import securevault.server.red.ManejadorMensaje;

/**
 * Manejador en memoria que guarda las peticiones recibidas y contesta
 * siempre con la misma respuesta.
 */
public final class EnMemoriaManejadorMensaje implements ManejadorMensaje {

    private final Mensaje respuestaFija;
    private final List<Mensaje> peticionesRecibidas;

    /**
     * Crea el manejador con la respuesta que devolverá.
     *
     * @param respuestaFija respuesta para cualquier petición
     */
    public EnMemoriaManejadorMensaje(Mensaje respuestaFija) {
        this.respuestaFija = respuestaFija;
        this.peticionesRecibidas = new ArrayList<>();
    }

    /**
     * Devuelve las peticiones atendidas en orden.
     *
     * @return vista no modificable de las peticiones
     */
    public List<Mensaje> getPeticionesRecibidas() {
        return Collections.unmodifiableList(peticionesRecibidas);
    }

    @Override
    public Mensaje atender(Mensaje peticion) {
        peticionesRecibidas.add(peticion);
        return respuestaFija;
    }
}
