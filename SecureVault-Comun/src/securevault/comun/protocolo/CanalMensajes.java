package securevault.comun.protocolo;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Objects;

/**
 * Envía y recibe mensajes sobre un par de flujos usando tramas: un entero de
 * 4 bytes con la longitud seguido del contenido. Rechaza tramas vacías o más
 * grandes que {@link #TAMANO_MAXIMO_TRAMA} para no reservar memoria sin
 * límite ante datos maliciosos.
 */
public final class CanalMensajes {

    /** Tamaño máximo en bytes del contenido de una trama. */
    public static final int TAMANO_MAXIMO_TRAMA = 4 * 1024 * 1024;

    private static final String MENSAJE_ENTRADA_NULA = "El flujo de entrada es obligatorio";
    private static final String MENSAJE_SALIDA_NULA = "El flujo de salida es obligatorio";
    private static final String MENSAJE_CONTENIDO_NULO = "El contenido de la trama es obligatorio";
    private static final String MENSAJE_TAMANO_INVALIDO = "El tamaño de la trama está fuera del rango permitido";

    private final DataInputStream entrada;
    private final DataOutputStream salida;

    /**
     * Crea un canal sobre los flujos de una conexión.
     *
     * @param entrada flujo del que se leen las tramas
     * @param salida flujo en el que se escriben las tramas
     */
    public CanalMensajes(InputStream entrada, OutputStream salida) {
        this.entrada = new DataInputStream(Objects.requireNonNull(entrada, MENSAJE_ENTRADA_NULA));
        this.salida = new DataOutputStream(Objects.requireNonNull(salida, MENSAJE_SALIDA_NULA));
    }

    /**
     * Codifica un mensaje y lo envía en una trama.
     *
     * @param mensaje mensaje a enviar
     * @throws IOException si el mensaje excede el tamaño de trama o falla la escritura
     */
    public void enviar(Mensaje mensaje) throws IOException {
        enviarTrama(CodificadorMensaje.codificar(mensaje));
    }

    /**
     * Recibe una trama y la convierte en mensaje.
     *
     * @return mensaje recibido
     * @throws java.io.EOFException si el otro extremo cerró la conexión
     * @throws ExcepcionProtocolo si la trama o el mensaje no tienen formato válido
     * @throws IOException si falla la lectura
     */
    public Mensaje recibir() throws IOException {
        return CodificadorMensaje.decodificar(recibirTrama());
    }

    /**
     * Envía bytes en una trama. Sirve para reenviar contenido cifrado sin
     * interpretarlo.
     *
     * @param contenido bytes a enviar
     * @throws ExcepcionProtocolo si el contenido está vacío o excede el tamaño máximo
     * @throws IOException si falla la escritura
     */
    public void enviarTrama(byte[] contenido) throws IOException {
        Objects.requireNonNull(contenido, MENSAJE_CONTENIDO_NULO);
        validarTamano(contenido.length);
        salida.writeInt(contenido.length);
        salida.write(contenido);
        salida.flush();
    }

    /**
     * Recibe el contenido de una trama.
     *
     * @return bytes de la trama
     * @throws java.io.EOFException si el otro extremo cerró la conexión
     * @throws ExcepcionProtocolo si la longitud anunciada está fuera de rango
     * @throws IOException si falla la lectura
     */
    public byte[] recibirTrama() throws IOException {
        int tamano = entrada.readInt();
        validarTamano(tamano);
        byte[] contenido = new byte[tamano];
        entrada.readFully(contenido);
        return contenido;
    }

    private static void validarTamano(int tamano) throws ExcepcionProtocolo {
        boolean esTamanoInvalido = tamano <= 0 || tamano > TAMANO_MAXIMO_TRAMA;
        if (esTamanoInvalido) {
            throw new ExcepcionProtocolo(MENSAJE_TAMANO_INVALIDO);
        }
    }
}
