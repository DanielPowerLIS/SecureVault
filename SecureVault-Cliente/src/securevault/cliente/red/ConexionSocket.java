package securevault.cliente.red;

import java.io.IOException;
import java.net.Socket;
import java.security.PublicKey;
import java.util.Objects;
import securevault.comun.cifrado.ExcepcionCifrado;
import securevault.comun.protocolo.CanalCifrado;
import securevault.comun.protocolo.CanalMensajes;
import securevault.comun.protocolo.Mensaje;

public final class ConexionSocket implements ConexionServidor {

    private static final int TIEMPO_ESPERA_MS = 90_000;
    private static final String MENSAJE_HOST_NULO = "El host del proxy es obligatorio";
    private static final String MENSAJE_LLAVE_NULA = "La llave pública del servidor es obligatoria";
    private static final String MENSAJE_PETICION_NULA = "La petición es obligatoria";
    private static final String MENSAJE_CANAL_INVALIDO = "No se pudo cifrar la petición o descifrar la respuesta";

    private final String host;
    private final int puerto;
    private final PublicKey llavePublicaServidor;

    public ConexionSocket(String host, int puerto, PublicKey llavePublicaServidor) {
        this.host = Objects.requireNonNull(host, MENSAJE_HOST_NULO);
        this.puerto = puerto;
        this.llavePublicaServidor = Objects.requireNonNull(llavePublicaServidor, MENSAJE_LLAVE_NULA);
    }

    @Override
    public Mensaje enviar(Mensaje peticion) throws IOException {
        Objects.requireNonNull(peticion, MENSAJE_PETICION_NULA);
        CanalCifrado cifrado = new CanalCifrado();
        Mensaje respuesta;
        try (Socket socket = new Socket(host, puerto)) {
            socket.setSoTimeout(TIEMPO_ESPERA_MS);
            CanalMensajes canal = new CanalMensajes(socket.getInputStream(), socket.getOutputStream());
            canal.enviarTrama(cifrado.cifrarPeticion(llavePublicaServidor, peticion));
            respuesta = cifrado.descifrarRespuesta(canal.recibirTrama());
        } catch (ExcepcionCifrado excepcion) {
            throw new IOException(MENSAJE_CANAL_INVALIDO, excepcion);
        } finally {
            cifrado.cerrar();
        }
        return respuesta;
    }
}
