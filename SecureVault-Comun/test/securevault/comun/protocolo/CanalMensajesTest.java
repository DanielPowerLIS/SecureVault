package securevault.comun.protocolo;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Collections;
import org.junit.Test;

import static org.junit.Assert.assertEquals;

/**
 * Pruebas de {@link CanalMensajes} sobre flujos en memoria.
 */
public class CanalMensajesTest {

    private static final String CAMPO_FOLIO = "folio";
    private static final String VALOR_FOLIO = "ORD-0001";
    private static final byte[] SIN_DATOS = {};
    private static final int LONGITUD_CERO = 0;
    private static final int BYTE_EXTRA = 1;

    @Test
    public void recibir_MensajeEnviado_DevuelveMismosCampos() throws IOException {
        Mensaje mensajeEnviado = new Mensaje(TipoMensaje.AUTORIZAR_ORDEN,
                Collections.singletonMap(CAMPO_FOLIO, VALOR_FOLIO));
        Mensaje mensajeRecibido = crearCanalDeLectura(escribirMensaje(mensajeEnviado)).recibir();
        assertEquals(mensajeEnviado.getCampos(), mensajeRecibido.getCampos());
    }

    @Test(expected = EOFException.class)
    public void recibir_FlujoVacio_LanzaFinDeArchivo() throws IOException {
        crearCanalDeLectura(SIN_DATOS).recibir();
    }

    @Test(expected = ExcepcionProtocolo.class)
    public void recibirTrama_LongitudMayorAlMaximo_LanzaExcepcion() throws IOException {
        crearCanalDeLectura(crearEncabezado(CanalMensajes.TAMANO_MAXIMO_TRAMA + BYTE_EXTRA)).recibirTrama();
    }

    @Test(expected = ExcepcionProtocolo.class)
    public void recibirTrama_LongitudCero_LanzaExcepcion() throws IOException {
        crearCanalDeLectura(crearEncabezado(LONGITUD_CERO)).recibirTrama();
    }

    @Test(expected = ExcepcionProtocolo.class)
    public void enviarTrama_ContenidoMayorAlMaximo_LanzaExcepcion() throws IOException {
        CanalMensajes canal = new CanalMensajes(new ByteArrayInputStream(SIN_DATOS), new ByteArrayOutputStream());
        canal.enviarTrama(new byte[CanalMensajes.TAMANO_MAXIMO_TRAMA + BYTE_EXTRA]);
    }

    private static byte[] escribirMensaje(Mensaje mensaje) throws IOException {
        ByteArrayOutputStream flujoSalida = new ByteArrayOutputStream();
        new CanalMensajes(new ByteArrayInputStream(SIN_DATOS), flujoSalida).enviar(mensaje);
        return flujoSalida.toByteArray();
    }

    private static byte[] crearEncabezado(int longitud) {
        return ByteBuffer.allocate(Integer.BYTES).putInt(longitud).array();
    }

    private static CanalMensajes crearCanalDeLectura(byte[] datos) {
        return new CanalMensajes(new ByteArrayInputStream(datos), new ByteArrayOutputStream());
    }
}
