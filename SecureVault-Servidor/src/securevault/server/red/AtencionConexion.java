package securevault.server.red;

import java.io.IOException;
import java.net.Socket;
import java.security.GeneralSecurityException;
import java.util.Objects;
import java.util.logging.Level;
import java.util.logging.Logger;
import securevault.comun.cifrado.ExcepcionCifrado;
import securevault.comun.protocolo.CanalCifrado;
import securevault.comun.protocolo.CanalMensajes;
import securevault.comun.protocolo.CodigoError;
import securevault.comun.protocolo.Mensaje;

/**
 * Atiende una conexión en su propio hilo: verifica la firma HMAC del proxy,
 * descifra la petición, la despacha y envía la respuesta cifrada. Cada
 * conexión lleva una sola petición.
 */
final class AtencionConexion implements Runnable {

    private static final Logger REGISTRO = Logger.getLogger(AtencionConexion.class.getName());
    private static final int TIEMPO_ESPERA_MS = 10_000;
    private static final String MENSAJE_CONEXION_NULA = "La conexión es obligatoria";
    private static final String MENSAJE_DESPACHADOR_NULO = "El despachador es obligatorio";
    private static final String MENSAJE_LLAVES_NULAS = "Las llaves del servidor son obligatorias";
    private static final String MENSAJE_CONEXION_FALLIDA = "Se cerró una conexión por una falla de red";
    private static final String MENSAJE_FALLA_MANEJADOR = "Un manejador falló al atender una petición";
    private static final String MENSAJE_FIRMA_INVALIDA = "La firma HMAC del proxy no es válida";
    private static final String MENSAJE_PETICION_RECHAZADA = "Se rechazó una petición con firma o cifrado inválido desde ";

    private final Socket conexion;
    private final DespachadorMensajes despachador;
    private final LlavesServidor llaves;

    /**
     * Prepara la atención de una conexión aceptada.
     *
     * @param conexion socket aceptado por el servidor
     * @param despachador despachador de peticiones
     * @param llaves firmador HMAC compartido con el proxy y llave privada RSA
     */
    AtencionConexion(Socket conexion, DespachadorMensajes despachador, LlavesServidor llaves) {
        this.conexion = Objects.requireNonNull(conexion, MENSAJE_CONEXION_NULA);
        this.despachador = Objects.requireNonNull(despachador, MENSAJE_DESPACHADOR_NULO);
        this.llaves = Objects.requireNonNull(llaves, MENSAJE_LLAVES_NULAS);
    }

    /**
     * Atiende la petición y cierra la conexión. Si la firma o el cifrado no
     * son válidos, cierra sin responder y lo registra en el log del servidor.
     */
    @Override
    public void run() {
        CanalCifrado cifrado = new CanalCifrado();
        try (Socket socket = conexion) {
            socket.setSoTimeout(TIEMPO_ESPERA_MS);
            CanalMensajes canal = new CanalMensajes(socket.getInputStream(), socket.getOutputStream());
            Mensaje peticion = cifrado.descifrarPeticion(llaves.getLlavePrivada(), recibirFirmado(canal));
            canal.enviarTrama(cifrado.cifrarRespuesta(responder(peticion)));
        } catch (ExcepcionCifrado excepcion) {
            REGISTRO.log(Level.WARNING, MENSAJE_PETICION_RECHAZADA + conexion.getInetAddress().getHostAddress(),
                    excepcion);
        } catch (IOException | GeneralSecurityException excepcion) {
            REGISTRO.log(Level.WARNING, MENSAJE_CONEXION_FALLIDA, excepcion);
        } finally {
            cifrado.cerrar();
        }
    }

    /**
     * Recibe el Access Key ID, la firma y la petición cifrada del proxy, y
     * rechaza la petición si la firma no coincide.
     */
    private byte[] recibirFirmado(CanalMensajes canal)
            throws IOException, GeneralSecurityException, ExcepcionCifrado {
        byte[] accessKeyId = canal.recibirTrama();
        byte[] firma = canal.recibirTrama();
        byte[] contenido = canal.recibirTrama();
        if (!llaves.getFirmador().verificar(accessKeyId, contenido, firma)) {
            throw new ExcepcionCifrado(MENSAJE_FIRMA_INVALIDA);
        }
        return contenido;
    }

    /**
     * Despacha la petición. Si un manejador falla de forma inesperada, el
     * detalle queda en el log del servidor y el cliente solo recibe
     * {@link CodigoError#ERROR_INTERNO}.
     */
    private Mensaje responder(Mensaje peticion) {
        Mensaje respuesta;
        try {
            respuesta = despachador.despachar(peticion);
        } catch (RuntimeException excepcion) {
            REGISTRO.log(Level.SEVERE, MENSAJE_FALLA_MANEJADOR, excepcion);
            respuesta = Mensaje.crearError(CodigoError.ERROR_INTERNO);
        }
        return respuesta;
    }
}
