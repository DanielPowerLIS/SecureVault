package securevault.cliente.seguridad;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.interfaces.RSAKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;

/** Carga y valida la llave pública RSA del servidor incluida como recurso. */
public final class CargadorLlavePublicaServidor {

    private static final String RECURSO =
            "/securevault/cliente/seguridad/servidor-publica.der";
    private static final int TAMANO_MAXIMO_BYTES = 2048;
    private static final int TAMANO_RSA_MINIMO_BITS = 2048;
    private static final int TAMANO_RSA_MAXIMO_BITS = 4096;

    private CargadorLlavePublicaServidor() {
    }

    public static PublicKey cargar()
            throws IOException, GeneralSecurityException {

        byte[] codificacion;
        try (InputStream entrada =
                CargadorLlavePublicaServidor.class
                        .getResourceAsStream(RECURSO)) {
            if (entrada == null) {
                throw new IOException(
                        "No se encontró la llave pública del servidor.");
            }
            codificacion = leerLimitado(entrada);
        }

        try {
            PublicKey llave = KeyFactory.getInstance("RSA")
                    .generatePublic(new X509EncodedKeySpec(codificacion));

            if (!(llave instanceof RSAKey)) {
                throw new GeneralSecurityException(
                        "La llave pública no es RSA.");
            }

            int bits = ((RSAKey) llave).getModulus().bitLength();
            if (bits < TAMANO_RSA_MINIMO_BITS
                    || bits > TAMANO_RSA_MAXIMO_BITS) {
                throw new GeneralSecurityException(
                        "El tamaño de la llave pública no es válido.");
            }

            return llave;
        } finally {
            Arrays.fill(codificacion, (byte) 0);
        }
    }

    private static byte[] leerLimitado(InputStream entrada)
            throws IOException {

        ByteArrayOutputStream salida = new ByteArrayOutputStream();
        byte[] bloque = new byte[512];
        int total = 0;
        int leidos;

        try {
            while ((leidos = entrada.read(bloque)) != -1) {
                total += leidos;
                if (total > TAMANO_MAXIMO_BYTES) {
                    throw new IOException(
                            "El archivo de llave pública excede el tamaño permitido.");
                }
                salida.write(bloque, 0, leidos);
            }
            return salida.toByteArray();
        } finally {
            Arrays.fill(bloque, (byte) 0);
        }
    }
}
