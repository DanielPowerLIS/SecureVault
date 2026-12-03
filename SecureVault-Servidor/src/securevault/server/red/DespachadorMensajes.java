package securevault.server.red;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import securevault.comun.protocolo.CodigoError;
import securevault.comun.protocolo.Mensaje;
import securevault.comun.protocolo.TipoMensaje;
import securevault.server.datos.UsuarioRepository;
import securevault.server.datos.TokenRevocadoRepository;
import java.util.Objects;

/**
 * Envía cada petición al {@link ManejadorMensaje} registrado para su tipo.
 * Los manejadores se registran al arrancar el servidor, antes de aceptar
 * conexiones.
 */
public final class DespachadorMensajes {

    private static final String MENSAJE_TIPO_NULO = "El tipo de mensaje es obligatorio";
    private static final String MENSAJE_MANEJADOR_NULO = "El manejador es obligatorio";
    private static final String MENSAJE_PETICION_NULA = "La petición es obligatoria";
    private static final String MENSAJE_TIPO_REPETIDO = "Ya hay un manejador registrado para el tipo ";
    private final UsuarioRepository usuarios;
    private final TokenRevocadoRepository tokensRevocados;

    private final Map<TipoMensaje, ManejadorMensaje> manejadores;

    /**
     * Crea un despachador sin manejadores.
     */
    public DespachadorMensajes(UsuarioRepository usuarios, TokenRevocadoRepository tokensRevocados) {
        this.usuarios = Objects.requireNonNull(usuarios);
        this.tokensRevocados = Objects.requireNonNull(tokensRevocados);
        this.manejadores = new ConcurrentHashMap<>();
    }

    /**
     * Registra el manejador de un tipo de mensaje.
     *
     * @param tipo tipo de mensaje que atiende el manejador
     * @param manejador manejador del tipo
     * @throws IllegalStateException si el tipo ya tiene manejador
     */
    public void registrar(TipoMensaje tipo, ManejadorMensaje manejador) {
        Objects.requireNonNull(tipo, MENSAJE_TIPO_NULO);
        Objects.requireNonNull(manejador, MENSAJE_MANEJADOR_NULO);
        ManejadorMensaje manejadorAnterior = manejadores.putIfAbsent(tipo, manejador);
        if (manejadorAnterior != null) {
            throw new IllegalStateException(MENSAJE_TIPO_REPETIDO + tipo);
        }
    }

    /**
     * Atiende una petición con el manejador de su tipo.
     *
     * @param peticion mensaje recibido
     * @return respuesta del manejador o error {@link CodigoError#TIPO_NO_SOPORTADO}
     *         si nadie atiende ese tipo
     */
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
