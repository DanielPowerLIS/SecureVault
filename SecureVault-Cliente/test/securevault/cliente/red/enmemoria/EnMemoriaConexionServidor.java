package securevault.cliente.red.enmemoria;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import securevault.cliente.red.ConexionServidor;
import securevault.comun.protocolo.Mensaje;

/**
 * Conexión en memoria para probar pantallas y servicios del cliente sin
 * proxy ni servidor. Guarda las peticiones enviadas y contesta siempre con
 * la misma respuesta.
 */
public final class EnMemoriaConexionServidor implements ConexionServidor {

    private final Mensaje respuestaFija;
    private final List<Mensaje> peticionesEnviadas;

    /**
     * Crea la conexión con la respuesta que devolverá.
     *
     * @param respuestaFija respuesta para cualquier petición
     */
    public EnMemoriaConexionServidor(Mensaje respuestaFija) {
        this.respuestaFija = respuestaFija;
        this.peticionesEnviadas = new ArrayList<>();
    }

    /**
     * Devuelve las peticiones enviadas en orden.
     *
     * @return vista no modificable de las peticiones
     */
    public List<Mensaje> getPeticionesEnviadas() {
        return Collections.unmodifiableList(peticionesEnviadas);
    }

    @Override
    public Mensaje enviar(Mensaje peticion) {
        peticionesEnviadas.add(peticion);
        return respuestaFija;
    }
}
