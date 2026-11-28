package securevault.comun.protocolo;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.Test;

import static org.junit.Assert.assertEquals;

/**
 * Pruebas de {@link CodificadorMensaje}.
 */
public class CodificadorMensajeTest {

    private static final String CAMPO_BENEFICIARIO = "beneficiario";
    private static final String VALOR_BENEFICIARIO = "Muñoz Peña Ángel";
    private static final String CAMPO_MONTO = "monto";
    private static final String VALOR_MONTO = "2500.75";
    private static final String TIPO_INEXISTENTE = "TIPO_INEXISTENTE";
    private static final int LONGITUD_NEGATIVA = -1;
    private static final int SIN_CAMPOS = 0;
    private static final int BYTE_FALTANTE = 1;
    private static final int BYTE_SOBRANTE = 1;

    @Test
    public void decodificar_MensajeCodificado_ConservaTipo() throws ExcepcionProtocolo {
        Mensaje mensajeDecodificado = CodificadorMensaje.decodificar(CodificadorMensaje.codificar(crearOrden()));
        assertEquals(TipoMensaje.REGISTRAR_ORDEN, mensajeDecodificado.getTipo());
    }

    @Test
    public void decodificar_MensajeConAcentos_ConservaCampos() throws ExcepcionProtocolo {
        Mensaje orden = crearOrden();
        Mensaje mensajeDecodificado = CodificadorMensaje.decodificar(CodificadorMensaje.codificar(orden));
        assertEquals(orden.getCampos(), mensajeDecodificado.getCampos());
    }

    @Test(expected = ExcepcionProtocolo.class)
    public void decodificar_BytesTruncados_LanzaExcepcion() throws ExcepcionProtocolo {
        byte[] bytesCompletos = CodificadorMensaje.codificar(crearOrden());
        CodificadorMensaje.decodificar(Arrays.copyOf(bytesCompletos, bytesCompletos.length - BYTE_FALTANTE));
    }

    @Test(expected = ExcepcionProtocolo.class)
    public void decodificar_BytesSobrantes_LanzaExcepcion() throws ExcepcionProtocolo {
        byte[] bytesCompletos = CodificadorMensaje.codificar(crearOrden());
        CodificadorMensaje.decodificar(Arrays.copyOf(bytesCompletos, bytesCompletos.length + BYTE_SOBRANTE));
    }

    @Test(expected = ExcepcionProtocolo.class)
    public void decodificar_TipoInexistente_LanzaExcepcion() throws ExcepcionProtocolo {
        byte[] tipo = TIPO_INEXISTENTE.getBytes(StandardCharsets.UTF_8);
        ByteBuffer bytesConTipoInexistente = ByteBuffer.allocate(Integer.BYTES + tipo.length + Integer.BYTES);
        bytesConTipoInexistente.putInt(tipo.length).put(tipo).putInt(SIN_CAMPOS);
        CodificadorMensaje.decodificar(bytesConTipoInexistente.array());
    }

    @Test(expected = ExcepcionProtocolo.class)
    public void decodificar_LongitudNegativa_LanzaExcepcion() throws ExcepcionProtocolo {
        ByteBuffer bytesConLongitudNegativa = ByteBuffer.allocate(Integer.BYTES);
        bytesConLongitudNegativa.putInt(LONGITUD_NEGATIVA);
        CodificadorMensaje.decodificar(bytesConLongitudNegativa.array());
    }

    private static Mensaje crearOrden() {
        Map<String, String> campos = new LinkedHashMap<>();
        campos.put(CAMPO_BENEFICIARIO, VALOR_BENEFICIARIO);
        campos.put(CAMPO_MONTO, VALOR_MONTO);
        return new Mensaje(TipoMensaje.REGISTRAR_ORDEN, campos);
    }
}
