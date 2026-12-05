package securevault.server.seguridad;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Objects;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

public final class VerificadorContrasena {

    public static final int ITERACIONES_NUEVA_CUENTA = 600_000;

    private static final int TAMANO_SAL_BYTES = 32;
    private static final int TAMANO_HASH_BYTES = 32;
    private static final int LONGITUD_HASH_BITS = TAMANO_HASH_BYTES * Byte.SIZE;
    private static final int MAX_ITERACIONES_ACEPTADAS = 2_000_000;

    private final SecureRandom aleatorio = new SecureRandom();

    public byte[] generarSal() {
        byte[] sal = new byte[TAMANO_SAL_BYTES];
        aleatorio.nextBytes(sal);
        return sal;
    }

    /**
     * Deriva el hash y consume la contraseña: limpia el char[] recibido.
     */
    public byte[] derivarHash(
            char[] contrasena,
            byte[] sal,
            int iteraciones)
            throws GeneralSecurityException {

        Objects.requireNonNull(contrasena, "La contraseña es obligatoria");

        PBEKeySpec especificacion = null;
        try {
            validarParametros(contrasena, sal, iteraciones);

            especificacion = new PBEKeySpec(
                    contrasena,
                    sal,
                    iteraciones,
                    LONGITUD_HASH_BITS);

            SecretKeyFactory fabrica =
                    SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");

            return fabrica.generateSecret(especificacion).getEncoded();
        } finally {
            if (especificacion != null) {
                especificacion.clearPassword();
            }
            Arrays.fill(contrasena, '\0');
        }
    }

    /**
     * Verifica y consume la contraseña: limpia el char[] recibido.
     */
    public boolean verificar(
            char[] contrasena,
            byte[] sal,
            byte[] hashEsperado,
            int iteraciones)
            throws GeneralSecurityException {

        Objects.requireNonNull(contrasena, "La contraseña es obligatoria");

        byte[] hashCalculado = null;
        try {
            if (hashEsperado == null
                    || hashEsperado.length != TAMANO_HASH_BYTES) {
                return false;
            }

            hashCalculado = derivarHash(contrasena, sal, iteraciones);
            return MessageDigest.isEqual(hashEsperado, hashCalculado);
        } finally {
            Arrays.fill(contrasena, '\0');
            if (hashCalculado != null) {
                Arrays.fill(hashCalculado, (byte) 0);
            }
        }
    }

    private static void validarParametros(
            char[] contrasena,
            byte[] sal,
            int iteraciones) {

        if (contrasena.length == 0) {
            throw new IllegalArgumentException(
                    "La contraseña no puede estar vacía");
        }
        if (sal == null || sal.length != TAMANO_SAL_BYTES) {
            throw new IllegalArgumentException(
                    "La sal debe medir 32 bytes");
        }
        if (iteraciones <= 0
                || iteraciones > MAX_ITERACIONES_ACEPTADAS) {
            throw new IllegalArgumentException(
                    "El número de iteraciones no es válido");
        }
    }
}
