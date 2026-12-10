/**
 *
 * @author daniel
 */
package securevault.server.red;

import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import securevault.comun.protocolo.CodigoError;
import securevault.comun.protocolo.Mensaje;
import securevault.comun.protocolo.TipoMensaje;






public final class DespachadorMensajes {

    private static final String MENSAJE_TIPO_NULO = "El tipo de mensaje es obligatorio";
    private static final String MENSAJE_MANEJADOR_NULO = "El manejador es obligatorio";
    private static final String MENSAJE_PETICION_NULA = "La petición es obligatoria";
    private static final String MENSAJE_TIPO_REPETIDO = "Ya hay un manejador registrado para el tipo ";

    private final Map<TipoMensaje, ManejadorMensaje> manejadores;




    public DespachadorMensajes() {
        this.manejadores = new ConcurrentHashMap<>();
    }








    public void registrar(TipoMensaje tipo, ManejadorMensaje manejador) {
        Objects.requireNonNull(tipo, MENSAJE_TIPO_NULO);
        Objects.requireNonNull(manejador, MENSAJE_MANEJADOR_NULO);
        ManejadorMensaje manejadorAnterior = manejadores.putIfAbsent(tipo, manejador);
        if (manejadorAnterior != null) {
            throw new IllegalStateException(MENSAJE_TIPO_REPETIDO + tipo);
        }
    }








    public Mensaje despachar(Mensaje peticion) {
        Objects.requireNonNull(peticion, MENSAJE_PETICION_NULA);
        ManejadorMensaje manejador = manejadores.get(peticion.getTipo());
        Mensaje respuesta;
        if (manejador == null) {
            respuesta = Mensaje.crearError(CodigoError.TIPO_NO_SOPORTADO);
        } else {
            respuesta = manejador.atender(peticion);
        }
        return respuesta;
    }
}
