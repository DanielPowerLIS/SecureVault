package securevault.comun.cifrado;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.Objects;
import java.util.regex.Pattern;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 *
 * @author Gabriel Hernández Martínez
 */
public final class FirmadorHmac {

    public static final String VARIABLE_PSK = "SECUREVAULT_PSK";
    public static final String VARIABLE_ACCESS_KEY_ID = "SECUREVAULT_ACCESS_KEY_ID";

    private static final String ALGORITMO = "HmacSHA256";
    private static final Pattern FORMATO_ACCESS_KEY_ID = Pattern.compile("[A-Za-z0-9_-]{4,64}");
    private static final int TAMANO_MINIMO_PSK_BYTES = 32;
    private static final String MENSAJE_ID_NULO = "Falta la variable de entorno " + VARIABLE_ACCESS_KEY_ID;
    private static final String MENSAJE_PSK_NULA = "Falta la variable de entorno " + VARIABLE_PSK;
    private static final String MENSAJE_ID_INVALIDO = "El Access Key ID solo admite letras, números, - y _, de 4 a 64 caracteres";
    private static final String MENSAJE_PSK_CORTA = "La PSK debe medir al menos 32 bytes";

    private final byte[] accessKeyId;
    private final SecretKeySpec llave;

    /**
     * Guarda el Access Key ID y la llave compartida si los dos tienen el formato y tamaño correctos.
     */
    public FirmadorHmac(String accessKeyId, byte[] psk) {
        Objects.requireNonNull(accessKeyId, MENSAJE_ID_NULO);
        Objects.requireNonNull(psk, MENSAJE_PSK_NULA);
        if (!FORMATO_ACCESS_KEY_ID.matcher(accessKeyId).matches()) {
            throw new IllegalArgumentException(MENSAJE_ID_INVALIDO);
        }
        if (psk.length < TAMANO_MINIMO_PSK_BYTES) {
            throw new IllegalArgumentException(MENSAJE_PSK_CORTA);
        }
        this.accessKeyId = accessKeyId.getBytes(StandardCharsets.UTF_8);
        this.llave = new SecretKeySpec(psk, ALGORITMO);
    }

    /**
     * Crea el firmador con el Access Key ID y la llave de las variables de entorno.
     */
    public static FirmadorHmac desdeVariablesEntorno() {
        String accessKeyId = System.getenv(VARIABLE_ACCESS_KEY_ID);
        String psk = Objects.requireNonNull(System.getenv(VARIABLE_PSK), MENSAJE_PSK_NULA);
        return new FirmadorHmac(accessKeyId, Base64.getDecoder().decode(psk));
    }

    public byte[] getAccessKeyId() {
        return accessKeyId.clone();
    }

    /**
     * Calcula la firma del Access Key ID junto con el contenido.
     */
    public byte[] firmar(byte[] contenido) throws GeneralSecurityException {
        Mac mac = Mac.getInstance(ALGORITMO);
        mac.init(llave);
        mac.update(accessKeyId);
        return mac.doFinal(contenido);
    }

    /**
     * Revisa que el Access Key ID y la firma recibidos coincidan con los propios.
     */
    public boolean verificar(byte[] accessKeyIdRecibido, byte[] contenido, byte[] firma) throws GeneralSecurityException {
        boolean esMismoId = MessageDigest.isEqual(accessKeyId, accessKeyIdRecibido);
        boolean esMismaFirma = MessageDigest.isEqual(firmar(contenido), firma);
        return esMismoId && esMismaFirma;
    }
}
