package securevault.comun.cifrado;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Objects;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public final class CifradorAesGcm {

    public static final int TAMANO_LLAVE_BYTES = 32;

    private static final String ALGORITMO = "AES";
    private static final String TRANSFORMACION = "AES/GCM/NoPadding";
    private static final int TAMANO_IV_BYTES = 12;
    private static final int INICIO_IV = 0;
    private static final int TAMANO_ETIQUETA_BITS = 128;
    private static final int TAMANO_ETIQUETA_BYTES = TAMANO_ETIQUETA_BITS / Byte.SIZE;
    private static final String MENSAJE_LLAVE_NULA = "La llave es obligatoria";
    private static final String MENSAJE_DATOS_NULOS = "Los datos son obligatorios";
    private static final String MENSAJE_LLAVE_INVALIDA = "La llave debe medir 32 bytes";
    private static final String MENSAJE_DATOS_INCOMPLETOS = "Los datos cifrados están incompletos";
    private static final String MENSAJE_DATOS_ALTERADOS = "Los datos cifrados fueron alterados o la llave no corresponde";
    private static final String MENSAJE_ALGORITMO_NO_DISPONIBLE = "AES-GCM no está disponible en la máquina virtual";

    private final SecureRandom generadorAleatorio;

    public CifradorAesGcm() {
        this.generadorAleatorio = new SecureRandom();
    }

    public byte[] generarLlave() {
        byte[] llave = new byte[TAMANO_LLAVE_BYTES];
        generadorAleatorio.nextBytes(llave);
        return llave;
    }

    public byte[] cifrar(byte[] llave, byte[] datos) throws ExcepcionCifrado {
        return cifrar(llave, datos, null);
    }

    public byte[] cifrar(
            byte[] llave,
            byte[] datos,
            byte[] datosAutenticados)
            throws ExcepcionCifrado {

        validarLlave(llave);
        Objects.requireNonNull(datos, MENSAJE_DATOS_NULOS);
        byte[] iv = new byte[TAMANO_IV_BYTES];
        generadorAleatorio.nextBytes(iv);
        byte[] cifrado;
        try {
            Cipher cifrador = Cipher.getInstance(TRANSFORMACION);
            cifrador.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(llave, ALGORITMO),
                    new GCMParameterSpec(TAMANO_ETIQUETA_BITS, iv));
            if (tieneContenido(datosAutenticados)) {
                cifrador.updateAAD(datosAutenticados);
            }
            cifrado = cifrador.doFinal(datos);
        } catch (GeneralSecurityException excepcion) {
            throw new ExcepcionCifrado(MENSAJE_ALGORITMO_NO_DISPONIBLE, excepcion);
        }
        return ByteBuffer.allocate(iv.length + cifrado.length).put(iv).put(cifrado).array();
    }

    public byte[] descifrar(byte[] llave, byte[] datosCifrados) throws ExcepcionCifrado {
        return descifrar(llave, datosCifrados, null);
    }

    public byte[] descifrar(
            byte[] llave,
            byte[] datosCifrados,
            byte[] datosAutenticados)
            throws ExcepcionCifrado {

        validarLlave(llave);
        Objects.requireNonNull(datosCifrados, MENSAJE_DATOS_NULOS);
        if (datosCifrados.length < TAMANO_IV_BYTES + TAMANO_ETIQUETA_BYTES) {
            throw new ExcepcionCifrado(MENSAJE_DATOS_INCOMPLETOS);
        }
        byte[] datos;
        try {
            Cipher cifrador = Cipher.getInstance(TRANSFORMACION);
            cifrador.init(Cipher.DECRYPT_MODE, new SecretKeySpec(llave, ALGORITMO),
                    new GCMParameterSpec(TAMANO_ETIQUETA_BITS, datosCifrados, INICIO_IV, TAMANO_IV_BYTES));
            if (tieneContenido(datosAutenticados)) {
                cifrador.updateAAD(datosAutenticados);
            }
            datos = cifrador.doFinal(datosCifrados, TAMANO_IV_BYTES, datosCifrados.length - TAMANO_IV_BYTES);
        } catch (AEADBadTagException excepcion) {
            throw new ExcepcionCifrado(MENSAJE_DATOS_ALTERADOS, excepcion);
        } catch (GeneralSecurityException excepcion) {
            throw new ExcepcionCifrado(MENSAJE_ALGORITMO_NO_DISPONIBLE, excepcion);
        }
        return datos;
    }

    private static void validarLlave(byte[] llave) {
        Objects.requireNonNull(llave, MENSAJE_LLAVE_NULA);
        if (llave.length != TAMANO_LLAVE_BYTES) {
            throw new IllegalArgumentException(MENSAJE_LLAVE_INVALIDA);
        }
    }

    private static boolean tieneContenido(byte[] datosAutenticados) {
        return datosAutenticados != null && datosAutenticados.length > 0;
    }
}
