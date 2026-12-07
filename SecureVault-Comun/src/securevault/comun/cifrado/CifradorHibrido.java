package securevault.comun.cifrado;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.interfaces.RSAKey;
import java.security.spec.MGF1ParameterSpec;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

/** Cifra sobres pequeños con AES-GCM y envuelve la llave AES con RSA-OAEP. */
public final class CifradorHibrido {

    public static final byte TIPO_LOGIN = 1;
    public static final byte TIPO_MFA = 2;
    public static final byte TIPO_CANAL = 3;

    private static final byte VERSION = 1;
    private static final int TAMANO_CABECERA_FIJA = 4;
    private static final int TAMANO_LLAVE_AES = 32;
    private static final int TAMANO_RSA_MINIMO_BITS = 2048;
    private static final int TAMANO_RSA_MAXIMO_BYTES = 512;
    private static final int MAX_DATOS_BYTES = 4096;
    private static final int SOBRECARGA_AES_GCM_BYTES = 28;
    private static final String TRANSFORMACION_RSA = "RSA/ECB/OAEPPadding";
    private static final String MENSAJE_SOBRE_INVALIDO =
            "El sobre cifrado no es válido.";

    private final SecureRandom aleatorio = new SecureRandom();
    private final CifradorAesGcm cifradorAes = new CifradorAesGcm();

    /**
     * Crea un sobre con encabezado autenticado, llave AES envuelta y datos GCM.
     */
    public byte[] cifrar(
            PublicKey llavePublicaServidor,
            byte tipo,
            byte[] datos)
            throws ExcepcionCifrado {

        validarTipo(tipo);
        validarDatos(datos);
        int longitudRsa = validarLlaveRsa(llavePublicaServidor);

        byte[] llaveAes = null;
        byte[] llaveEnvuelta = null;
        byte[] cabecera = null;
        byte[] datosCifrados = null;
        try {
            llaveAes = cifradorAes.generarLlave();
            llaveEnvuelta = envolverLlave(llavePublicaServidor, llaveAes);
            if (llaveEnvuelta.length != longitudRsa) {
                throw new ExcepcionCifrado(MENSAJE_SOBRE_INVALIDO);
            }

            cabecera = crearCabecera(tipo, llaveEnvuelta);
            datosCifrados = cifradorAes.cifrar(
                    llaveAes, datos, cabecera);

            byte[] sobre = new byte[cabecera.length + datosCifrados.length];
            System.arraycopy(cabecera, 0, sobre, 0, cabecera.length);
            System.arraycopy(
                    datosCifrados, 0, sobre, cabecera.length,
                    datosCifrados.length);
            return sobre;
        } catch (GeneralSecurityException excepcion) {
            throw new ExcepcionCifrado(MENSAJE_SOBRE_INVALIDO, excepcion);
        } finally {
            limpiar(llaveAes);
            limpiar(llaveEnvuelta);
            limpiar(cabecera);
            limpiar(datosCifrados);
        }
    }

    /** Descifra un sobre y comprueba el tipo esperado y la etiqueta GCM. */
    public byte[] descifrar(
            PrivateKey llavePrivadaServidor,
            byte tipoEsperado,
            byte[] sobre)
            throws ExcepcionCifrado {

        validarTipo(tipoEsperado);
        int longitudRsa = validarLlaveRsa(llavePrivadaServidor);
        int longitudMinima = TAMANO_CABECERA_FIJA
                + longitudRsa + SOBRECARGA_AES_GCM_BYTES;
        int longitudMaxima = TAMANO_CABECERA_FIJA
                + TAMANO_RSA_MAXIMO_BYTES + MAX_DATOS_BYTES
                + SOBRECARGA_AES_GCM_BYTES;

        if (sobre == null
                || sobre.length < longitudMinima
                || sobre.length > longitudMaxima) {
            throw new ExcepcionCifrado(MENSAJE_SOBRE_INVALIDO);
        }

        ByteBuffer buffer = ByteBuffer.wrap(sobre);
        byte version = buffer.get();
        byte tipo = buffer.get();
        int longitudLlaveEnvuelta = buffer.getShort() & 0xffff;
        if (version != VERSION
                || tipo != tipoEsperado
                || longitudLlaveEnvuelta != longitudRsa
                || buffer.remaining() < longitudLlaveEnvuelta
                        + SOBRECARGA_AES_GCM_BYTES) {
            throw new ExcepcionCifrado(MENSAJE_SOBRE_INVALIDO);
        }

        int longitudCabecera =
                TAMANO_CABECERA_FIJA + longitudLlaveEnvuelta;
        byte[] cabecera = Arrays.copyOfRange(sobre, 0, longitudCabecera);
        byte[] llaveEnvuelta = new byte[longitudLlaveEnvuelta];
        buffer.get(llaveEnvuelta);
        byte[] datosCifrados = new byte[buffer.remaining()];
        buffer.get(datosCifrados);

        byte[] llaveAes = null;
        byte[] datos = null;
        try {
            llaveAes = desenvolverLlave(
                    llavePrivadaServidor, llaveEnvuelta);
            if (llaveAes.length != TAMANO_LLAVE_AES) {
                throw new ExcepcionCifrado(MENSAJE_SOBRE_INVALIDO);
            }

            datos = cifradorAes.descifrar(
                    llaveAes, datosCifrados, cabecera);
            if (datos.length > MAX_DATOS_BYTES) {
                throw new ExcepcionCifrado(MENSAJE_SOBRE_INVALIDO);
            }

            byte[] resultado = datos;
            datos = null;
            return resultado;
        } catch (GeneralSecurityException excepcion) {
            throw new ExcepcionCifrado(MENSAJE_SOBRE_INVALIDO, excepcion);
        } finally {
            limpiar(cabecera);
            limpiar(llaveEnvuelta);
            limpiar(datosCifrados);
            limpiar(llaveAes);
            limpiar(datos);
        }
    }

    private byte[] envolverLlave(PublicKey llavePublica, byte[] llaveAes)
            throws GeneralSecurityException {
        Cipher rsa = Cipher.getInstance(TRANSFORMACION_RSA);
        rsa.init(
                Cipher.ENCRYPT_MODE,
                llavePublica,
                parametrosOaep(),
                aleatorio);
        return rsa.doFinal(llaveAes);
    }

    private byte[] desenvolverLlave(PrivateKey llavePrivada, byte[] llaveEnvuelta)
            throws GeneralSecurityException {
        Cipher rsa = Cipher.getInstance(TRANSFORMACION_RSA);
        rsa.init(
                Cipher.DECRYPT_MODE,
                llavePrivada,
                parametrosOaep());
        return rsa.doFinal(llaveEnvuelta);
    }

    private static OAEPParameterSpec parametrosOaep() {
        return new OAEPParameterSpec(
                "SHA-256",
                "MGF1",
                MGF1ParameterSpec.SHA256,
                PSource.PSpecified.DEFAULT);
    }

    private static byte[] crearCabecera(byte tipo, byte[] llaveEnvuelta) {
        ByteBuffer buffer = ByteBuffer.allocate(
                TAMANO_CABECERA_FIJA + llaveEnvuelta.length);
        buffer.put(VERSION);
        buffer.put(tipo);
        buffer.putShort((short) llaveEnvuelta.length);
        buffer.put(llaveEnvuelta);
        return buffer.array();
    }

    private static int validarLlaveRsa(Key llave) throws ExcepcionCifrado {
        if (!(llave instanceof RSAKey)) {
            throw new ExcepcionCifrado(MENSAJE_SOBRE_INVALIDO);
        }

        int bits = ((RSAKey) llave).getModulus().bitLength();
        int bytes = (bits + 7) / 8;
        if (bits < TAMANO_RSA_MINIMO_BITS
                || bytes > TAMANO_RSA_MAXIMO_BYTES) {
            throw new ExcepcionCifrado(MENSAJE_SOBRE_INVALIDO);
        }
        return bytes;
    }

    private static void validarTipo(byte tipo) throws ExcepcionCifrado {
        if (tipo != TIPO_LOGIN && tipo != TIPO_MFA && tipo != TIPO_CANAL) {
            throw new ExcepcionCifrado(MENSAJE_SOBRE_INVALIDO);
        }
    }

    private static void validarDatos(byte[] datos) throws ExcepcionCifrado {
        if (datos == null || datos.length > MAX_DATOS_BYTES) {
            throw new ExcepcionCifrado(MENSAJE_SOBRE_INVALIDO);
        }
    }

    private static void limpiar(byte[] datos) {
        if (datos != null) {
            Arrays.fill(datos, (byte) 0);
        }
    }
}
