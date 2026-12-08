package securevault.cliente.seguridad;

import java.io.IOException;
import java.security.PublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import securevault.cliente.red.ConexionServidor;
import securevault.comun.protocolo.CamposOrden;
import securevault.comun.protocolo.Mensaje;
import securevault.comun.protocolo.TipoMensaje;

/**
 *
 * @author adair
 */
public final class ServicioRegistroLlavePublica {

    private final ConexionServidor conexion;

    public ServicioRegistroLlavePublica(ConexionServidor conexion) {
        this.conexion = Objects.requireNonNull(
                conexion, "La conexión con el servidor es obligatoria.");
    }

    public Mensaje registrar(String tokenSesion, PublicKey llavePublica)
            throws IOException {

        if (tokenSesion == null || tokenSesion.trim().isEmpty()
                || tokenSesion.length() > 2048) {
            throw new IllegalArgumentException("El token de sesión no es válido.");
        }

        if (!(llavePublica instanceof RSAPublicKey)) {
            throw new IllegalArgumentException("Se requiere una llave pública RSA.");
        }

        RSAPublicKey llaveRsa = (RSAPublicKey) llavePublica;
        int longitudBits = llaveRsa.getModulus().bitLength();
        if (longitudBits < 2048 || longitudBits > 4096) {
            throw new IllegalArgumentException(
                    "La llave pública RSA debe medir entre 2048 y 4096 bits.");
        }

        byte[] llavePublicaDer = llavePublica.getEncoded();
        if (!"X.509".equals(llavePublica.getFormat())
                || llavePublicaDer == null || llavePublicaDer.length == 0
                || llavePublicaDer.length > 1024) {
            throw new IllegalArgumentException(
                    "La llave pública debe estar en formato X.509 DER válido.");
        }

        Map<String, String> campos = new LinkedHashMap<>();
        campos.put(Mensaje.CAMPO_TOKEN, tokenSesion);
        campos.put(CamposOrden.CAMPO_LLAVE_PUBLICA,
                Base64.getEncoder().encodeToString(llavePublicaDer));

        Mensaje respuesta = conexion.enviar(
                new Mensaje(TipoMensaje.REGISTRAR_LLAVE_PUBLICA, campos));

        if (respuesta == null
                || (respuesta.getTipo() != TipoMensaje.RESPUESTA_EXITOSA
                    && respuesta.getTipo() != TipoMensaje.RESPUESTA_ERROR)) {
            throw new IOException(
                    "La respuesta al registro de la llave pública no es válida.");
        }

        return respuesta;
    }
}
