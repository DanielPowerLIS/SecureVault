package securevault.comun.protocolo;

import java.nio.ByteBuffer;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.Objects;
import securevault.comun.cifrado.CifradorAesGcm;
import securevault.comun.cifrado.CifradorHibrido;
import securevault.comun.cifrado.ExcepcionCifrado;

/**
 *
 * @author Gabriel Hernández Martínez
 */
public final class CanalCifrado {

    private static final String MENSAJE_LLAVE_NULA = "La llave RSA del servidor es obligatoria";
    private static final String MENSAJE_MENSAJE_NULO = "El mensaje es obligatorio";
    private static final String MENSAJE_TRAMA_INVALIDA = "La trama cifrada no es válida";
    private static final String MENSAJE_SIN_LLAVE_SESION = "El canal todavía no tiene llave de sesión";

    private final CifradorHibrido cifradorHibrido;
    private final CifradorAesGcm cifradorAes;
    private byte[] llaveSesion;

    /**
     * Prepara un canal sin llave de sesión; cada conexión usa su propio canal.
     */
    public CanalCifrado() {
        this.cifradorHibrido = new CifradorHibrido();
        this.cifradorAes = new CifradorAesGcm();
    }

    /**
     * Del lado del cliente: crea la llave de sesión, la mete en un sobre RSA-OAEP
     * con la llave pública del servidor y cifra la petición con AES-GCM.
     */
    public byte[] cifrarPeticion(PublicKey llavePublicaServidor, Mensaje peticion) throws ExcepcionCifrado {
        Objects.requireNonNull(llavePublicaServidor, MENSAJE_LLAVE_NULA);
        Objects.requireNonNull(peticion, MENSAJE_MENSAJE_NULO);
        llaveSesion = cifradorAes.generarLlave();
        byte[] sobre = cifradorHibrido.cifrar(llavePublicaServidor, CifradorHibrido.TIPO_CANAL, llaveSesion);
        byte[] cuerpo = cifrar(peticion);
        return ByteBuffer.allocate(Integer.BYTES + sobre.length + cuerpo.length)
                .putInt(sobre.length)
                .put(sobre)
                .put(cuerpo)
                .array();
    }

    /**
     * Del lado del servidor: abre el sobre con la llave privada para obtener la
     * llave de sesión y descifra la petición.
     */
    public Mensaje descifrarPeticion(PrivateKey llavePrivadaServidor, byte[] trama)
            throws ExcepcionCifrado, ExcepcionProtocolo {
        Objects.requireNonNull(llavePrivadaServidor, MENSAJE_LLAVE_NULA);
        boolean tramaIncompleta = trama == null || trama.length < Integer.BYTES;
        if (tramaIncompleta) {
            throw new ExcepcionCifrado(MENSAJE_TRAMA_INVALIDA);
        }
        ByteBuffer lector = ByteBuffer.wrap(trama);
        int longitudSobre = lector.getInt();
        boolean sobreFueraDeRango = longitudSobre <= 0 || longitudSobre > lector.remaining();
        if (sobreFueraDeRango) {
            throw new ExcepcionCifrado(MENSAJE_TRAMA_INVALIDA);
        }
        byte[] sobre = new byte[longitudSobre];
        lector.get(sobre);
        byte[] cuerpo = new byte[lector.remaining()];
        lector.get(cuerpo);
        llaveSesion = cifradorHibrido.descifrar(llavePrivadaServidor, CifradorHibrido.TIPO_CANAL, sobre);
        if (llaveSesion.length != CifradorAesGcm.TAMANO_LLAVE_BYTES) {
            throw new ExcepcionCifrado(MENSAJE_TRAMA_INVALIDA);
        }
        return descifrar(cuerpo);
    }

    /**
     * Del lado del servidor: cifra la respuesta con la llave de sesión de la petición.
     */
    public byte[] cifrarRespuesta(Mensaje respuesta) throws ExcepcionCifrado {
        Objects.requireNonNull(respuesta, MENSAJE_MENSAJE_NULO);
        return cifrar(respuesta);
    }

    /**
     * Del lado del cliente: descifra la respuesta con la llave de sesión que creó.
     */
    public Mensaje descifrarRespuesta(byte[] trama) throws ExcepcionCifrado, ExcepcionProtocolo {
        Objects.requireNonNull(trama, MENSAJE_TRAMA_INVALIDA);
        return descifrar(trama);
    }

    /**
     * Borra la llave de sesión de la memoria.
     */
    public void cerrar() {
        if (llaveSesion != null) {
            Arrays.fill(llaveSesion, (byte) 0);
        }
    }

    private byte[] cifrar(Mensaje mensaje) throws ExcepcionCifrado {
        byte[] enClaro = CodificadorMensaje.codificar(mensaje);
        byte[] cifrado;
        try {
            cifrado = cifradorAes.cifrar(llaveDeSesion(), enClaro);
        } finally {
            Arrays.fill(enClaro, (byte) 0);
        }
        return cifrado;
    }

    private Mensaje descifrar(byte[] cifrado) throws ExcepcionCifrado, ExcepcionProtocolo {
        byte[] enClaro = cifradorAes.descifrar(llaveDeSesion(), cifrado);
        Mensaje mensaje;
        try {
            mensaje = CodificadorMensaje.decodificar(enClaro);
        } finally {
            Arrays.fill(enClaro, (byte) 0);
        }
        return mensaje;
    }

    private byte[] llaveDeSesion() {
        if (llaveSesion == null) {
            throw new IllegalStateException(MENSAJE_SIN_LLAVE_SESION);
        }
        return llaveSesion;
    }
}
