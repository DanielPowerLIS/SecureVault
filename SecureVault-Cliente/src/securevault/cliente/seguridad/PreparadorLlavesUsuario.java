package securevault.cliente.seguridad;

import java.io.IOException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.util.Arrays;

/**
 *
 * @author adair
 */
public final class PreparadorLlavesUsuario {

    public PublicKey crearArchivo(
            Path rutaArchivo,
            String nombreUsuario,
            char[] contrasena) throws IOException, GeneralSecurityException {
        try {
            if (contrasena == null || contrasena.length < 12) {
                throw new IllegalArgumentException(
                        "La contraseña debe tener al menos 12 caracteres.");
            }
            KeyPair llavesUsuario =
                    new GeneradorLlavesUsuario().generarParLlaves();
            X509Certificate certificado =
                    new GeneradorCertificadoUsuario().generarCertificado(
                            llavesUsuario, nombreUsuario);
            new AlmacenLlavesUsuario().guardar(
                    rutaArchivo, llavesUsuario, certificado, contrasena);
            return llavesUsuario.getPublic();
        } finally {
            if (contrasena != null) {
                Arrays.fill(contrasena, '\0');
            }
        }
    }

    public PublicKey recuperarPublica(Path rutaArchivo, char[] contrasena)
            throws IOException, GeneralSecurityException {
        try {
            return new AlmacenLlavesUsuario()
                    .cargar(rutaArchivo, contrasena).getPublic();
        } finally {
            if (contrasena != null) {
                Arrays.fill(contrasena, '\0');
            }
        }
    }
}
