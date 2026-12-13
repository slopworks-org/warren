package org.slopworks.warren.vpn

import android.service.quicksettings.Tile
import org.junit.Assert.assertEquals
import org.junit.Test

class WarrenTileTest {
    @Test
    fun mapsPhasesToExpectedTileStateAndToggleAction() {
        assertEquals(Tile.STATE_INACTIVE, tileStateFor(Phase.OFF))
        assertEquals(Tile.STATE_INACTIVE, tileStateFor(Phase.DISCONNECTING))
        assertEquals(Tile.STATE_ACTIVE, tileStateFor(Phase.CONNECTING))
        assertEquals(Tile.STATE_ACTIVE, tileStateFor(Phase.CONNECTED))
        assertEquals(Tile.STATE_ACTIVE, tileStateFor(Phase.RECOVERING))

        assertEquals(TileToggleAction.CONNECT, tileToggleActionFor(Phase.OFF))
        assertEquals(TileToggleAction.CONNECT, tileToggleActionFor(Phase.DISCONNECTING))
        assertEquals(TileToggleAction.DISCONNECT, tileToggleActionFor(Phase.CONNECTING))
        assertEquals(TileToggleAction.DISCONNECT, tileToggleActionFor(Phase.CONNECTED))
        assertEquals(TileToggleAction.DISCONNECT, tileToggleActionFor(Phase.RECOVERING))
    }
}
