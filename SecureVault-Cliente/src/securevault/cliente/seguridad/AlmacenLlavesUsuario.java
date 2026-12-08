package securevault.cliente.seguridad;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.channels.Channels;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.util.Arrays;
import java.util.EnumSet;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 *
 * @author adair
 */
public final class AlmacenLlavesUsuario {

    private static final String TIPO_ALMACEN = "PKCS12-DEF-AES256-AES128";
    private static final String ALIAS_FIRMA = "firma-usuario";
    private static final int LONGITUD_MINIMA_CONTRASENA = 12;
    private static final long TAMANO_MAXIMO_ALMACEN_BYTES = 64 * 1024;

    public void guardar(
            Path rutaAlmacen,
            KeyPair llavesUsuario,
            X509Certificate certificadoUsuario,
            char[] contrasena) throws IOException, GeneralSecurityException {

        byte[] contenidoAlmacen = null;
        try {
            validarContrasena(contrasena);
            Path ruta = validarRuta(rutaAlmacen);
            validarLlaves(llavesUsuario, certificadoUsuario);

            KeyStore almacen = crearAlmacen();
            almacen.load(null, contrasena);
            almacen.setKeyEntry(
                    ALIAS_FIRMA,
                    llavesUsuario.getPrivate(),
                    contrasena,
                    new Certificate[]{certificadoUsuario});

            try (ByteArrayOutputStream salida = new ByteArrayOutputStream()) {
                almacen.store(salida, contrasena);
                contenidoAlmacen = salida.toByteArray();
            }

            if (contenidoAlmacen.length > TAMANO_MAXIMO_ALMACEN_BYTES) {
                throw new GeneralSecurityException(
                        "El almacén supera el tamaño permitido.");
            }

            Files.createDirectories(ruta.getParent());
            escribirArchivoNuevo(ruta, contenidoAlmacen);
        } finally {
            limpiarContrasena(contrasena);
            if (contenidoAlmacen != null) {
                Arrays.fill(contenidoAlmacen, (byte) 0);
            }
        }
    }

    public KeyPair cargar(
            Path rutaAlmacen,
            char[] contrasena) throws IOException, GeneralSecurityException {

        try {
            validarContrasena(contrasena);
            Path ruta = validarRuta(rutaAlmacen);

            if (!Files.isRegularFile(ruta)) {
                throw new IOException("No se encontró el almacén de llaves.");
            }

            long tamanoArchivo = Files.size(ruta);
            if (tamanoArchivo <= 0
                    || tamanoArchivo > TAMANO_MAXIMO_ALMACEN_BYTES) {
                throw new IOException("El tamaño del almacén no es válido.");
            }

            KeyStore almacen = crearAlmacen();
            try (InputStream entrada = Files.newInputStream(ruta)) {
                almacen.load(entrada, contrasena);
            }

            Key llave = almacen.getKey(ALIAS_FIRMA, contrasena);
            Certificate certificado = almacen.getCertificate(ALIAS_FIRMA);

            if (!(llave instanceof java.security.PrivateKey)
                    || !(certificado instanceof X509Certificate)) {
                throw new GeneralSecurityException(
                        "El almacén no contiene las llaves de firma esperadas.");
            }

            KeyPair llavesUsuario = new KeyPair(
                    certificado.getPublicKey(),
                    (java.security.PrivateKey) llave);

            validarLlaves(llavesUsuario, (X509Certificate) certificado);
            return llavesUsuario;
        } finally {
            limpiarContrasena(contrasena);
        }
    }

    private static KeyStore crearAlmacen() throws GeneralSecurityException {
        return KeyStore.getInstance(
                TIPO_ALMACEN, new BouncyCastleProvider());
    }

    private static Path validarRuta(Path rutaAlmacen) {
        if (rutaAlmacen == null) {
            throw new IllegalArgumentException(
                    "La ubicación del almacén es obligatoria.");
        }

        Path ruta = rutaAlmacen.toAbsolutePath().normalize();
        if (ruta.getParent() == null) {
            throw new IllegalArgumentException(
                    "La ubicación debe indicar un archivo.");
        }
        return ruta;
    }

    private static void validarContrasena(char[] contrasena) {
        if (contrasena == null
                || contrasena.length < LONGITUD_MINIMA_CONTRASENA) {
            throw new IllegalArgumentException(
                    "La contraseña del almacén debe tener al menos 12 caracteres.");
        }
    }

    private static void limpiarContrasena(char[] contrasena) {
        if (contrasena != null) {
            Arrays.fill(contrasena, '\0');
        }
    }

    private static void validarLlaves(
            KeyPair llavesUsuario,
            X509Certificate certificado) throws GeneralSecurityException {

        if (llavesUsuario == null || llavesUsuario.getPrivate() == null
                || llavesUsuario.getPublic() == null || certificado == null) {
            throw new IllegalArgumentException(
                    "Las llaves y el certificado son obligatorios.");
        }

        if (!(llavesUsuario.getPublic() instanceof RSAPublicKey)
                || !"RSA".equals(llavesUsuario.getPrivate().getAlgorithm())
                || ((RSAPublicKey) llavesUsuario.getPublic())
                        .getModulus().bitLength() < 2048) {
            throw new GeneralSecurityException(
                    "Se requieren llaves RSA de al menos 2048 bits.");
        }

        certificado.checkValidity();
        certificado.verify(certificado.getPublicKey());

        if (!Arrays.equals(llavesUsuario.getPublic().getEncoded(),
                certificado.getPublicKey().getEncoded())) {
            throw new GeneralSecurityException(
                    "La llave pública no corresponde al certificado.");
        }

        byte[] comprobacion = new byte[32];
        byte[] firmaComprobacion = null;
        try {
            new SecureRandom().nextBytes(comprobacion);
            Signature firmador = Signature.getInstance("SHA256withRSA");
            firmador.initSign(llavesUsuario.getPrivate());
            firmador.update(comprobacion);
            firmaComprobacion = firmador.sign();

            firmador.initVerify(llavesUsuario.getPublic());
            firmador.update(comprobacion);
            if (!firmador.verify(firmaComprobacion)) {
                throw new GeneralSecurityException(
                        "Las llaves pública y privada no corresponden.");
            }
        } finally {
            Arrays.fill(comprobacion, (byte) 0);
            if (firmaComprobacion != null) {
                Arrays.fill(firmaComprobacion, (byte) 0);
            }
        }
    }

    private static void escribirArchivoNuevo(
            Path ruta, byte[] contenido) throws IOException {

        boolean archivoCreado = false;
        try (OutputStream salida = abrirArchivoNuevo(ruta)) {
            archivoCreado = true;
            salida.write(contenido);
        } catch (IOException excepcion) {
            if (archivoCreado) {
                try {
                    Files.deleteIfExists(ruta);
                } catch (IOException limpiezaFallida) {
                    excepcion.addSuppressed(limpiezaFallida);
                }
            }
            throw excepcion;
        }
    }

    private static OutputStream abrirArchivoNuevo(Path ruta) throws IOException {
        if (Files.getFileStore(ruta.getParent())
                .supportsFileAttributeView("posix")) {
            return Channels.newOutputStream(Files.newByteChannel(
                    ruta,
                    EnumSet.of(StandardOpenOption.CREATE_NEW,
                            StandardOpenOption.WRITE),
                    PosixFilePermissions.asFileAttribute(
                            PosixFilePermissions.fromString("rw-------"))));
        }

        return Files.newOutputStream(ruta,
                StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
    }
}
