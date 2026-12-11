package securevault.comun.protocolo;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Objects;

public final class CanalMensajes {

    public static final int TAMANO_MAXIMO_TRAMA = 4 * 1024 * 1024;

    private static final String MENSAJE_ENTRADA_NULA = "El flujo de entrada es obligatorio";
    private static final String MENSAJE_SALIDA_NULA = "El flujo de salida es obligatorio";
    private static final String MENSAJE_CONTENIDO_NULO = "El contenido de la trama es obligatorio";
    private static final String MENSAJE_TAMANO_INVALIDO = "El tamaño de la trama está fuera del rango permitido";

    private final DataInputStream entrada;
    private final DataOutputStream salida;

    public CanalMensajes(InputStream entrada, OutputStream salida) {
        this.entrada = new DataInputStream(Objects.requireNonNull(entrada, MENSAJE_ENTRADA_NULA));
        this.salida = new DataOutputStream(Objects.requireNonNull(salida, MENSAJE_SALIDA_NULA));
    }

    public void enviar(Mensaje mensaje) throws IOException {
        enviarTrama(CodificadorMensaje.codificar(mensaje));
    }

    public Mensaje recibir() throws IOException {
        return CodificadorMensaje.decodificar(recibirTrama());
    }

    public void enviarTrama(byte[] contenido) throws IOException {
        Objects.requireNonNull(contenido, MENSAJE_CONTENIDO_NULO);
        validarTamano(contenido.length);
        salida.writeInt(contenido.length);
        salida.write(contenido);
        salida.flush();
    }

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
