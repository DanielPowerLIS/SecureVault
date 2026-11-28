package securevault.server.red;

import java.util.Collections;
import org.junit.Test;
import securevault.comun.protocolo.CodigoError;
import securevault.comun.protocolo.Mensaje;
import securevault.comun.protocolo.TipoMensaje;
import securevault.server.red.enmemoria.EnMemoriaManejadorMensaje;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertSame;

/**
 * Pruebas de {@link DespachadorMensajes}.
 */
public class DespachadorMensajesTest {

    private static final String CAMPO_FOLIO = "folio";
    private static final String VALOR_FOLIO = "ORD-0007";

    private final Mensaje respuestaExitosa = Mensaje.crearSinCampos(TipoMensaje.RESPUESTA_EXITOSA);
    private final Mensaje peticionRegistro = new Mensaje(TipoMensaje.REGISTRAR_ORDEN,
            Collections.singletonMap(CAMPO_FOLIO, VALOR_FOLIO));

    @Test
    public void despachar_TipoRegistrado_DevuelveRespuestaDelManejador() {
        DespachadorMensajes despachador = new DespachadorMensajes();
        despachador.registrar(TipoMensaje.REGISTRAR_ORDEN, new EnMemoriaManejadorMensaje(respuestaExitosa));
        assertSame(respuestaExitosa, despachador.despachar(peticionRegistro));
    }

    @Test
    public void despachar_TipoRegistrado_EntregaLaPeticionAlManejador() {
        DespachadorMensajes despachador = new DespachadorMensajes();
        EnMemoriaManejadorMensaje manejadorRegistro = new EnMemoriaManejadorMensaje(respuestaExitosa);
        despachador.registrar(TipoMensaje.REGISTRAR_ORDEN, manejadorRegistro);
        despachador.despachar(peticionRegistro);
        assertEquals(Collections.singletonList(peticionRegistro), manejadorRegistro.getPeticionesRecibidas());
    }

    @Test
    public void despachar_TipoSinManejador_DevuelveTipoNoSoportado() {
        Mensaje respuestaObtenida = new DespachadorMensajes().despachar(peticionRegistro);
        assertEquals(CodigoError.TIPO_NO_SOPORTADO, respuestaObtenida.getCodigoError());
    }

    @Test(expected = IllegalStateException.class)
    public void registrar_TipoRepetido_LanzaExcepcion() {
        DespachadorMensajes despachador = new DespachadorMensajes();
        despachador.registrar(TipoMensaje.REGISTRAR_ORDEN, new EnMemoriaManejadorMensaje(respuestaExitosa));
        despachador.registrar(TipoMensaje.REGISTRAR_ORDEN, new EnMemoriaManejadorMensaje(respuestaExitosa));
    }
}
