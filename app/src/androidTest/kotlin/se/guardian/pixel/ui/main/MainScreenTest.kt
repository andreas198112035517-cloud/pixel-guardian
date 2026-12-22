package se.guardian.pixel.ui.main

import androidx.activity.ComponentActivity
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import se.guardian.pixel.ui.GuardianCatalogPreview

class MainScreenTest {

    @get:Rule
    val composeTestRule = createAndroidComposeRule<ComponentActivity>()

    @Before
    fun setup() {
        composeTestRule.setContent { GuardianCatalogPreview() }
    }

    @Test
    fun catalogOwnershipHeadline_isVisible() {
        composeTestRule
            .onNodeWithText("100 % Gratis & Utan Reklam — Öppen Samhällssköld")
            .assertExists()
    }
}
