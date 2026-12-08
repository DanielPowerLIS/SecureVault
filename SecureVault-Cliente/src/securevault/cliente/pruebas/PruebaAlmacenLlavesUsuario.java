package securevault.cliente.pruebas;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import securevault.cliente.seguridad.AlmacenLlavesUsuario;
import securevault.cliente.seguridad.GeneradorCertificadoUsuario;
import securevault.cliente.seguridad.GeneradorLlavesUsuario;

/** Prueba local con llaves, contraseña y archivos temporales de prueba. */
public final class PruebaAlmacenLlavesUsuario {

    public static void main(String[] args) throws Exception {
        Path carpetaTemporal = Files.createTempDirectory("securevault-prueba-");
        Path rutaAlmacen = carpetaTemporal.resolve("llaves-prueba.p12");

        char[] contrasenaGuardado = generarContrasenaPrueba();
        char[] contrasenaCarga = Arrays.copyOf(
                contrasenaGuardado, contrasenaGuardado.length);
        char[] contrasenaIncorrecta = Arrays.copyOf(
                contrasenaGuardado, contrasenaGuardado.length);
        contrasenaIncorrecta[0] =
                contrasenaIncorrecta[0] == 'Z' ? 'Y' : 'Z';

        try {
            KeyPair llavesOriginales =
                    new GeneradorLlavesUsuario().generarParLlaves();
            System.out.println("1. Par RSA generado.");

            X509Certificate certificado =
                    new GeneradorCertificadoUsuario().generarCertificado(
                            llavesOriginales, "usuario-prueba-local");
            System.out.println("2. Certificado generado.");

            AlmacenLlavesUsuario almacen = new AlmacenLlavesUsuario();
            almacen.guardar(rutaAlmacen, llavesOriginales,
                    certificado, contrasenaGuardado);
            comprobarContrasenaLimpia(contrasenaGuardado);
            System.out.println("3. Archivo .p12 creado.");

            KeyPair llavesRecuperadas =
                    almacen.cargar(rutaAlmacen, contrasenaCarga);
            comprobarContrasenaLimpia(contrasenaCarga);

            if (!Arrays.equals(llavesOriginales.getPublic().getEncoded(),
                    llavesRecuperadas.getPublic().getEncoded())) {
                throw new IllegalStateException(
                        "La llave pública recuperada es diferente.");
            }
            System.out.println("4. Llaves recuperadas correctamente.");

            byte[] datosPrueba = "Comprobacion local del almacen"
                    .getBytes(StandardCharsets.UTF_8);
            Signature firmador = Signature.getInstance("SHA256withRSA");
            firmador.initSign(llavesRecuperadas.getPrivate());
            firmador.update(datosPrueba);
            byte[] firmaPrueba = firmador.sign();

            firmador.initVerify(llavesOriginales.getPublic());
            firmador.update(datosPrueba);
            if (!firmador.verify(firmaPrueba)) {
                throw new IllegalStateException(
                        "La firma no corresponde a la llave pública original.");
            }
            System.out.println("5. Firma verificada correctamente.");

            boolean accesoRechazado = false;
            try {
                almacen.cargar(rutaAlmacen, contrasenaIncorrecta);
            } catch (IOException | GeneralSecurityException excepcion) {
                accesoRechazado = true;
            }

            if (!accesoRechazado) {
                throw new IllegalStateException(
                        "El almacén aceptó una contraseña incorrecta.");
            }
            comprobarContrasenaLimpia(contrasenaIncorrecta);
            System.out.println("6. Contraseña incorrecta rechazada.");
            System.out.println("PRUEBA COMPLETADA CORRECTAMENTE.");
        } finally {
            Arrays.fill(contrasenaGuardado, '\0');
            Arrays.fill(contrasenaCarga, '\0');
            Arrays.fill(contrasenaIncorrecta, '\0');
            Files.deleteIfExists(rutaAlmacen);
            Files.deleteIfExists(carpetaTemporal);
        }
    }

    private static char[] generarContrasenaPrueba() {
        String caracteres =
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        SecureRandom aleatorio = new SecureRandom();
        char[] contrasena = new char[24];
        for (int indice = 0; indice < contrasena.length; indice++) {
            contrasena[indice] = caracteres.charAt(
                    aleatorio.nextInt(caracteres.length()));
        }
        return contrasena;
    }

    private static void comprobarContrasenaLimpia(char[] contrasena) {
        for (char caracter : contrasena) {
            if (caracter != '\0') {
                throw new IllegalStateException(
                        "El arreglo de contraseña no fue limpiado.");
            }
        }
    }
}
