package securevault.comun.protocolo;

import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Convierte un {@link Mensaje} en bytes y de regreso. Formato: longitud y
 * texto UTF-8 del tipo, número de campos y, por cada campo, longitud y texto
 * del nombre seguidos de longitud y texto del valor. Las longitudes son
 * enteros de 4 bytes.
 */
public final class CodificadorMensaje {

    private static final int BYTES_ENTERO = Integer.BYTES;
    private static final int MAXIMO_CAMPOS = 64;
    private static final String MENSAJE_NULO = "El mensaje es obligatorio";
    private static final String MENSAJE_DATOS_NULOS = "Los datos son obligatorios";
    private static final String MENSAJE_INCOMPLETO = "El mensaje está incompleto";
    private static final String MENSAJE_TIPO_DESCONOCIDO = "El tipo de mensaje no existe";
    private static final String MENSAJE_LONGITUD_INVALIDA = "La longitud de un texto no es válida";
    private static final String MENSAJE_CAMPOS_INVALIDOS = "El número de campos no es válido";
    private static final String MENSAJE_BYTES_SOBRANTES = "El mensaje tiene bytes de más";

    private CodificadorMensaje() {
    }

    /**
     * Convierte un mensaje en bytes.
     *
     * @param mensaje mensaje a convertir
     * @return bytes del mensaje
     */
    public static byte[] codificar(Mensaje mensaje) {
        Objects.requireNonNull(mensaje, MENSAJE_NULO);
        byte[] tipo = aBytes(mensaje.getTipo().name());
        List<byte[]> textosCampos = new ArrayList<>();
        for (Map.Entry<String, String> campo : mensaje.getCampos().entrySet()) {
            textosCampos.add(aBytes(campo.getKey()));
            textosCampos.add(aBytes(campo.getValue()));
        }
        int tamano = BYTES_ENTERO + tipo.length + BYTES_ENTERO;
        for (byte[] texto : textosCampos) {
            tamano += BYTES_ENTERO + texto.length;
        }
        ByteBuffer escritor = ByteBuffer.allocate(tamano);
        escribirTexto(escritor, tipo);
        escritor.putInt(mensaje.getCampos().size());
        for (byte[] texto : textosCampos) {
            escribirTexto(escritor, texto);
        }
        return escritor.array();
    }

    /**
     * Reconstruye un mensaje a partir de sus bytes.
     *
     * @param datos bytes producidos por {@link #codificar(Mensaje)}
     * @return mensaje reconstruido
     * @throws ExcepcionProtocolo si los bytes no respetan el formato
     */
    public static Mensaje decodificar(byte[] datos) throws ExcepcionProtocolo {
        Objects.requireNonNull(datos, MENSAJE_DATOS_NULOS);
        ByteBuffer lector = ByteBuffer.wrap(datos);
        Mensaje mensaje;
        try {
            TipoMensaje tipo = TipoMensaje.valueOf(leerTexto(lector));
            Map<String, String> campos = leerCampos(lector);
            if (lector.hasRemaining()) {
                throw new ExcepcionProtocolo(MENSAJE_BYTES_SOBRANTES);
            }
            mensaje = new Mensaje(tipo, campos);
        } catch (BufferUnderflowException excepcion) {
            throw new ExcepcionProtocolo(MENSAJE_INCOMPLETO, excepcion);
        } catch (IllegalArgumentException excepcion) {
            throw new ExcepcionProtocolo(MENSAJE_TIPO_DESCONOCIDO, excepcion);
        }
        return mensaje;
    }

    private static byte[] aBytes(String texto) {
        return texto.getBytes(StandardCharsets.UTF_8);
    }

    private static void escribirTexto(ByteBuffer escritor, byte[] texto) {
        escritor.putInt(texto.length);
        escritor.put(texto);
    }

    private static Map<String, String> leerCampos(ByteBuffer lector) throws ExcepcionProtocolo {
        int numeroCampos = lector.getInt();
        boolean esNumeroInvalido = numeroCampos < 0 || numeroCampos > MAXIMO_CAMPOS;
        if (esNumeroInvalido) {
            throw new ExcepcionProtocolo(MENSAJE_CAMPOS_INVALIDOS);
        }
        Map<String, String> campos = new LinkedHashMap<>();
        for (int indice = 0; indice < numeroCampos; indice++) {
            String nombre = leerTexto(lector);
            campos.put(nombre, leerTexto(lector));
        }
        return campos;
    }

    private static String leerTexto(ByteBuffer lector) throws ExcepcionProtocolo {
        int longitud = lector.getInt();
        boolean esLongitudInvalida = longitud < 0 || longitud > lector.remaining();
        if (esLongitudInvalida) {
            throw new ExcepcionProtocolo(MENSAJE_LONGITUD_INVALIDA);
        }
        byte[] texto = new byte[longitud];
        lector.get(texto);
        return new String(texto, StandardCharsets.UTF_8);
    }
}
