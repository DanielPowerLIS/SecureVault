package securevault.comun.protocolo;

import java.util.HashMap;
import java.util.Map;
import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;

/**
 * Pruebas de {@link Mensaje}.
 */
public class MensajeTest {

    private static final String CAMPO_MONTO = "monto";
    private static final String VALOR_MONTO = "1500.00";
    private static final String CAMPO_AGREGADO = "agregado";

    @Test(expected = IllegalArgumentException.class)
    public void constructor_CampoConValorNulo_LanzaExcepcion() {
        Map<String, String> camposConNulo = new HashMap<>();
        camposConNulo.put(CAMPO_MONTO, null);
        new Mensaje(TipoMensaje.REGISTRAR_ORDEN, camposConNulo);
    }

    @Test
    public void constructor_MapaOriginalModificado_ConservaCopia() {
        Map<String, String> camposOriginales = new HashMap<>();
        camposOriginales.put(CAMPO_MONTO, VALOR_MONTO);
        Mensaje mensaje = new Mensaje(TipoMensaje.REGISTRAR_ORDEN, camposOriginales);
        camposOriginales.put(CAMPO_AGREGADO, VALOR_MONTO);
        assertFalse(mensaje.tieneCampo(CAMPO_AGREGADO));
    }

    @Test(expected = UnsupportedOperationException.class)
    public void getCampos_IntentoDeModificar_LanzaExcepcion() {
        Mensaje mensaje = Mensaje.crearSinCampos(TipoMensaje.CONSULTAR_BITACORA);
        mensaje.getCampos().put(CAMPO_MONTO, VALOR_MONTO);
    }

    @Test
    public void crearError_TipoNoSoportado_DevuelveMismoCodigo() {
        Mensaje respuestaError = Mensaje.crearError(CodigoError.TIPO_NO_SOPORTADO);
        assertEquals(CodigoError.TIPO_NO_SOPORTADO, respuestaError.getCodigoError());
    }

    @Test(expected = IllegalStateException.class)
    public void getCodigoError_RespuestaExitosa_LanzaExcepcion() {
        Mensaje.crearSinCampos(TipoMensaje.RESPUESTA_EXITOSA).getCodigoError();
    }
}
